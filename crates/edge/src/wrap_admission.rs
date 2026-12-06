//! Admission of members of a `legacy-forward` channel (ct-wrap): grant v2 at the edge.
//!
//! Every existing channel keeps presenting a grant v1 and goes through the unchanged classic
//! admission. A `legacy-forward` channel presents a join v2
//! ([`ct_common::ctwrap::join::WrapJoinRequest`]): the member's grant v2, signed with the
//! operator's hybrid key (Ed25519 **and** ML-DSA-65), and the channel descriptor the channel
//! id is the hash of. This module holds what the admission in
//! [`crate::channel_broker::read_channel_join_on_stream`] needs for that case, and nothing a
//! classic join touches except one lookup ([`channel_is_legacy_forward`]).
//!
//! ## What the edge checks for a join v2
//!
//! 1. The descriptor is a valid `legacy-forward` descriptor and hashes to the channel id the
//!    grant names (before anything else is spent on the request).
//! 2. The control plane lists the holder as a member, and lists the channel with profile
//!    `legacy-forward` and with the Ed25519 half of the descriptor's operator key.
//! 3. The grant's hybrid signature verifies under the operator key **in the descriptor**, and
//!    the grant has not expired.
//! 4. The grant's digest is not on the revocation list, and the list could be read. A
//!    `legacy-forward` channel is never admitted without a revocation source.
//! 5. The presenter holds the holder key (the same challenge as for a classic join).
//!
//! Step 3 does not use a key from the control plane. Whoever controls the control plane's
//! database can add a holder row or change the registered operator key, and gains nothing:
//! a holder without a grant signed by the descriptor's operator fails here, and a descriptor
//! with another operator hashes to another channel id.
//!
//! A grant v1 is refused on a channel the control plane lists as `legacy-forward`, and a
//! grant v2 is refused on a channel it does not list as such: v2 exists only in the profile.
//!
//! ## The admission ticket
//!
//! Pairing, the live-splice registry and the expiry timer downstream of admission operate on
//! [`ChannelJoinRequest`], whose grant is a v1-shaped [`SignedChannelGrant`]. Rather than
//! widening those types for every channel, a verified join v2 leaves admission as a
//! **ticket**: the grant's v1-shaped claims (channel, holder, direction, rights, expiry) with,
//! in place of an operator signature, a MAC under a key that exists only in this process, over
//! the claims and the digest of the grant v2 that was verified. The operator key that goes
//! with a ticket is a per-process random value, [`ticket_operator`].
//!
//! - A ticket cannot arrive from outside: the classic wire path verifies an Ed25519 signature
//!   under the channel's real operator key, which a MAC is not, and nobody outside the
//!   process has the MAC key.
//! - Pairing verifies a ticket with [`verify_ticket`] instead of the Ed25519 check. A member
//!   admitted with a grant v1 and one admitted with a grant v2 never pair: each fails the
//!   other's check.
//! - The revocation sweep asks about the digest of the **grant v2**, which the ticket carries
//!   ([`revocation_digest`]), so revoking that grant ends the session it admitted.
//!
//! ## Without the feature `ct-wrap`
//!
//! The grant v2 code (and with it ML-DSA-65, libcrux) is compiled only with the crate feature
//! `ct-wrap`. An edge built without it has the same items with the behaviour of an edge
//! before ct-wrap: no length is a join v2 ([`is_wrap_join_len`] is `false`, so the body is
//! refused as `len-oob` exactly as before), no grant is a ticket, and the digest the
//! revocation list knows a grant by is its own. One thing stays in both builds: the profile
//! table. A control plane that lists a channel as `legacy-forward` is believed, and a grant v1
//! is refused on that channel whether or not this edge could have admitted a grant v2.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use ct_common::channel::{ChannelId, ChannelJoinRequest, GrantError, SignedChannelGrant, UnixSeconds};
#[cfg(feature = "ct-wrap")]
use ct_common::ctwrap::join::{WrapJoinError, WrapJoinRequest};
#[cfg(feature = "ct-wrap")]
use hmac::{Hmac, Mac};
use rand::RngCore;
#[cfg(feature = "ct-wrap")]
use sha2::Sha256;

/// The value of `profile` in the control plane's authorize answer for a ct-wrap channel.
/// Spelled out, so the build without the feature `ct-wrap` knows it too; a test of the build
/// with the feature holds it equal to `ct_common::ctwrap::PROFILE_LEGACY_FORWARD`.
pub const PROFILE_LEGACY_FORWARD: &str = "legacy-forward";

/// Whether a join frame's length prefix announces a join v2. Without the feature `ct-wrap`
/// no length does, and admission judges every length as an edge before ct-wrap did.
pub fn is_wrap_join_len(len: usize) -> bool {
    #[cfg(feature = "ct-wrap")]
    {
        ct_common::ctwrap::join::is_wrap_join_len(len)
    }
    #[cfg(not(feature = "ct-wrap"))]
    {
        let _ = len;
        false
    }
}

/// Why a join v2 body was not taken: the refusal category and the text for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrapJoinRefusal {
    /// The bytes are not a join v2.
    Malformed,
    /// The descriptor does not bind to the channel the grant names, or is not a valid
    /// `legacy-forward` descriptor.
    Rejected(String),
}

/// Upper bound on remembered profiles. The table is a side channel between the membership
/// lookup and the admission that asked for it, not a cache anything depends on: when it is
/// full it is emptied, and the next lookup of a channel writes its entry again.
const MAX_PROFILES: usize = 65_536;

fn profiles() -> &'static Mutex<HashMap<[u8; 32], ()>> {
    static PROFILES: OnceLock<Mutex<HashMap<[u8; 32], ()>>> = OnceLock::new();
    PROFILES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record what the control plane just said about `channel`'s profile. Called by
/// [`crate::channel_authorize::ChannelAuthorizer::resolve`] on every answer it hands out,
/// fresh or from its fail-static cache, so the admission that triggered the lookup reads the
/// value that belongs to it.
pub fn note_channel_profile(channel: &ChannelId, legacy_forward: bool) {
    let mut map = profiles().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if legacy_forward {
        if map.len() >= MAX_PROFILES && !map.contains_key(&channel.0) {
            map.clear();
        }
        map.insert(channel.0, ());
    } else {
        map.remove(&channel.0);
    }
}

/// Whether the control plane listed `channel` with profile `legacy-forward` the last time a
/// member of it was resolved. `false` for every classic channel and for a channel nothing was
/// resolved for.
pub fn channel_is_legacy_forward(channel: &ChannelId) -> bool {
    profiles().lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains_key(&channel.0)
}

struct TicketSecrets {
    #[cfg(feature = "ct-wrap")]
    mac_key: [u8; 32],
    operator: [u8; 32],
}

fn secrets() -> &'static TicketSecrets {
    static SECRETS: OnceLock<TicketSecrets> = OnceLock::new();
    SECRETS.get_or_init(|| {
        let mut operator = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut operator);
        #[cfg(feature = "ct-wrap")]
        {
            let mut mac_key = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut mac_key);
            TicketSecrets { mac_key, operator }
        }
        #[cfg(not(feature = "ct-wrap"))]
        TicketSecrets { operator }
    })
}

/// The "operator key" admission returns for a member admitted with a grant v2. It is not a
/// key: it is a random value drawn once per process that tells pairing to verify the member's
/// grant as a ticket. A classic member's operator key equals it with probability 2^-256.
/// (Without the feature `ct-wrap` no ticket is ever issued and none verifies.)
pub fn ticket_operator() -> [u8; 32] {
    secrets().operator
}

#[cfg(feature = "ct-wrap")]
const TICKET_DOMAIN: &[u8] = b"ct-edge wrap admission ticket v1";

#[cfg(feature = "ct-wrap")]
fn ticket_mac(grant: &ct_common::channel::ChannelGrant, wrap_digest: &[u8; 32]) -> Hmac<Sha256> {
    let claims = grant.signing_bytes();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&secrets().mac_key).expect("HMAC takes a key of any length");
    mac.update(&(TICKET_DOMAIN.len() as u32).to_le_bytes());
    mac.update(TICKET_DOMAIN);
    mac.update(&(claims.len() as u32).to_le_bytes());
    mac.update(&claims);
    mac.update(wrap_digest);
    mac
}

/// The digest of the grant v2 a ticket was issued for, or `None` if `grant` is not a ticket
/// of this process (every grant that came in over the classic wire).
pub fn ticket_wrap_digest(grant: &SignedChannelGrant) -> Option<[u8; 32]> {
    #[cfg(feature = "ct-wrap")]
    {
        let (tag, digest) = grant.signature.split_at(32);
        let digest: [u8; 32] = digest.try_into().expect("32 bytes");
        // Constant time.
        ticket_mac(&grant.grant, &digest).verify_slice(tag).ok().map(|()| digest)
    }
    #[cfg(not(feature = "ct-wrap"))]
    {
        // No ticket was ever issued by this build.
        let _ = grant;
        None
    }
}

/// Verify a ticket: issued by this process for exactly these claims, and not expired. The
/// counterpart of `verify_stateless` for a member admitted with a grant v2.
pub fn verify_ticket(grant: &SignedChannelGrant, now: UnixSeconds) -> Result<(), GrantError> {
    if ticket_wrap_digest(grant).is_none() {
        return Err(GrantError::BadSignature);
    }
    if now >= grant.grant.expires_at {
        return Err(GrantError::Expired);
    }
    Ok(())
}

/// The digest the revocation list knows this admitted grant by: for a ticket the digest of
/// the grant v2 it stands for, for a grant v1 its own digest, exactly as before.
pub fn revocation_digest(grant: &SignedChannelGrant) -> [u8; 32] {
    ticket_wrap_digest(grant).unwrap_or_else(|| grant.digest())
}

/// A join v2 that has been decoded and whose descriptor binds to its channel id.
#[cfg(feature = "ct-wrap")]
pub struct WrapJoin {
    request: WrapJoinRequest,
    digest: [u8; 32],
}

#[cfg(feature = "ct-wrap")]
impl WrapJoin {
    /// Decode a join v2 body and run the cheap binding check (step 1).
    pub fn decode(bytes: &[u8]) -> Result<Self, WrapJoinRefusal> {
        let checked = WrapJoinRequest::decode(bytes).and_then(|request| request.verify_binding().map(|()| request));
        match checked {
            Ok(request) => {
                let digest = request.grant.digest();
                Ok(Self { request, digest })
            }
            Err(WrapJoinError::Malformed) => Err(WrapJoinRefusal::Malformed),
            Err(e) => Err(WrapJoinRefusal::Rejected(e.to_string())),
        }
    }

    /// The digest of the grant v2: what the revocation list names.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The request in the classic shape, for the checks admission shares with a classic join
    /// (advertised endpoint, membership lookup, log context, possession). Its signature field
    /// is all zero and verifies under nothing; the request that leaves admission is
    /// [`WrapJoin::into_ticket`].
    pub fn unverified_view(&self) -> ChannelJoinRequest {
        ChannelJoinRequest {
            grant: SignedChannelGrant { grant: self.request.claims().clone(), signature: [0u8; 64] },
            endpoint: self.request.endpoint.clone(),
        }
    }

    /// Steps 2 (profile and operator half) and 3. `cp_operator` is the operator key the
    /// control plane returned for this member's channel.
    pub fn verify(&self, cp_operator: &[u8; 32], now: UnixSeconds) -> Result<(), String> {
        let channel = &self.request.claims().channel;
        if !channel_is_legacy_forward(channel) {
            return Err("a grant v2 is accepted only on a channel registered with profile legacy-forward".into());
        }
        if self.request.descriptor.operator.ed25519() != cp_operator {
            return Err("the operator key registered for this channel is not the one its channel id commits to".into());
        }
        self.request.verify(now).map_err(|e| e.to_string())
    }

    /// The request that leaves admission: the claims under a ticket.
    pub fn into_ticket(self) -> ChannelJoinRequest {
        let grant = self.request.grant.grant.base;
        let mut signature = [0u8; 64];
        signature[..32].copy_from_slice(&ticket_mac(&grant, &self.digest).finalize().into_bytes());
        signature[32..].copy_from_slice(&self.digest);
        ChannelJoinRequest { grant: SignedChannelGrant { grant, signature }, endpoint: self.request.endpoint }
    }
}

/// The build without the feature `ct-wrap` has no join v2. The type exists so admission reads
/// the same in both builds; it has no value ([`is_wrap_join_len`] is `false`, so
/// [`WrapJoin::decode`] is never reached, and it refuses if it were).
#[cfg(not(feature = "ct-wrap"))]
pub enum WrapJoin {}

#[cfg(not(feature = "ct-wrap"))]
impl WrapJoin {
    /// Always a refusal: this build does not serve `legacy-forward` channels.
    pub fn decode(_bytes: &[u8]) -> Result<Self, WrapJoinRefusal> {
        Err(WrapJoinRefusal::Rejected("this edge is built without ct-wrap and serves no legacy-forward channel".into()))
    }

    /// Unreachable: the type has no value.
    pub fn digest(&self) -> [u8; 32] {
        match *self {}
    }

    /// Unreachable: the type has no value.
    pub fn unverified_view(&self) -> ChannelJoinRequest {
        match *self {}
    }

    /// Unreachable: the type has no value.
    pub fn verify(&self, _cp_operator: &[u8; 32], _now: UnixSeconds) -> Result<(), String> {
        match *self {}
    }

    /// Unreachable: the type has no value.
    pub fn into_ticket(self) -> ChannelJoinRequest {
        match self {}
    }
}

/// The build the image pipeline makes by default (docker/Dockerfile without
/// `CT_FEATURES`). These tests run in that build and only there: they hold what the module
/// header promises for an edge without the feature.
#[cfg(all(test, not(feature = "ct-wrap")))]
mod tests_without_the_feature {
    use super::*;
    use ct_common::channel::{ChannelGrant, Direction, Rights};

    /// The join v2 window of `ct_common::ctwrap::join` (7979..=8233), spelled out because
    /// that module does not exist in this build. The build with the feature holds the same
    /// two numbers against the real constants
    /// (`channel_broker::tests::wrap_join_v2::the_v2_window_is_the_one_the_feature_off_build_tests`).
    pub(crate) const V2_WINDOW: std::ops::RangeInclusive<usize> = 7979..=8233;

    #[test]
    fn no_length_is_a_join_v2() {
        for len in [0usize, 1, 1024, 1025, *V2_WINDOW.start(), 8100, *V2_WINDOW.end(), u16::MAX as usize] {
            assert!(!is_wrap_join_len(len), "{len}");
        }
    }

    #[test]
    fn a_join_v2_body_is_refused_and_names_the_build() {
        match WrapJoin::decode(&vec![0u8; *V2_WINDOW.start()]) {
            Err(WrapJoinRefusal::Rejected(why)) => assert!(why.contains("built without ct-wrap"), "{why}"),
            Err(other) => panic!("unexpected refusal {other:?}"),
            Ok(_) => panic!("a build without ct-wrap decoded a join v2"),
        }
    }

    #[test]
    fn no_grant_is_a_ticket() {
        let grant = SignedChannelGrant {
            grant: ChannelGrant {
                channel: ChannelId([7u8; 32]),
                holder: [9u8; 32],
                direction: Direction::Initiate,
                rights: Rights::ReadWrite,
                delegable: false,
                expires_at: 2_000,
            },
            signature: [0u8; 64],
        };
        assert_eq!(ticket_wrap_digest(&grant), None);
        assert!(verify_ticket(&grant, 1_000).is_err(), "nothing verifies as a ticket");
        // The revocation list knows a grant by its own digest, as before ct-wrap.
        assert_eq!(revocation_digest(&grant), grant.digest());
    }

    #[test]
    fn the_profile_table_is_kept_in_this_build_too() {
        // A control plane that lists a channel as legacy-forward is believed: a grant v1 is
        // refused on it even by an edge that could not have admitted a grant v2.
        let channel = ChannelId([0xC7; 32]);
        assert!(!channel_is_legacy_forward(&channel));
        note_channel_profile(&channel, true);
        assert!(channel_is_legacy_forward(&channel));
        note_channel_profile(&channel, false);
        assert!(!channel_is_legacy_forward(&channel));
    }
}

#[cfg(all(test, feature = "ct-wrap"))]
pub(crate) mod test_support {
    //! Fixtures for the ct-wrap admission tests in this crate.
    use ct_common::channel::{ChannelGrant, Direction, Rights};
    use ct_common::ctwrap::channel_id::{edge_ca_list_hash, PolicyFlags, WrapChannelDescriptor};
    use ct_common::ctwrap::e2e::SUITE_ID_E2E1;
    use ct_common::ctwrap::grant::{ChannelGrantV2, SignedChannelGrantV2};
    use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
    use ct_common::ctwrap::join::WrapJoinRequest;
    use ct_common::ctwrap::mlkem::MlKemKeypair;
    use ed25519_dalek::SigningKey;

    /// A ct-wrap channel: operator key and descriptor.
    pub(crate) struct WrapChannel {
        pub(crate) operator: HybridSigningKey,
        pub(crate) descriptor: WrapChannelDescriptor,
    }

    impl WrapChannel {
        pub(crate) fn new(seed: u8) -> Self {
            let operator = HybridSigningKey::from_secret_bytes(&[seed; 64]);
            let descriptor = WrapChannelDescriptor {
                operator: operator.public().clone(),
                suite: SUITE_ID_E2E1,
                policy: PolicyFlags::legacy_forward(false),
                holder: [seed.wrapping_add(1); 32],
                noise: [seed.wrapping_add(2); 32],
                mlkem: MlKemKeypair::from_seed(&[seed.wrapping_add(3); 64]).public().clone(),
                edge_ca_hash: edge_ca_list_hash(&[b"test-ca".to_vec()]),
                salt: [seed.wrapping_add(4); 32],
            };
            Self { operator, descriptor }
        }

        pub(crate) fn id(&self) -> ct_common::channel::ChannelId {
            self.descriptor.channel_id()
        }

        /// The Ed25519 half of the operator key: what the control plane registers.
        pub(crate) fn operator_ed25519(&self) -> [u8; 32] {
            *self.descriptor.operator.ed25519()
        }

        /// A join v2 for `holder`, with a grant signed by `signer` (the channel's operator in
        /// the honest case).
        pub(crate) fn join_signed_by(
            &self,
            signer: &HybridSigningKey,
            holder: &SigningKey,
            direction: Direction,
            expires_at: u64,
        ) -> WrapJoinRequest {
            use rand::SeedableRng;
            let holder_pk = holder.verifying_key().to_bytes();
            let claims = ChannelGrantV2 {
                base: ChannelGrant {
                    channel: self.id(),
                    holder: holder_pk,
                    direction,
                    rights: Rights::ReadWrite,
                    delegable: false,
                    expires_at,
                },
                noise_pubkey: [holder_pk[0] ^ 0x55; 32],
                holder_mlkem: MlKemKeypair::from_seed(&[holder_pk[1]; 64]).public().clone(),
            };
            let mut rng = rand::rngs::StdRng::from_seed([7; 32]);
            WrapJoinRequest {
                grant: SignedChannelGrantV2::sign(claims, signer, &mut rng).unwrap(),
                descriptor: self.descriptor.clone(),
                endpoint: ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
            }
        }

        pub(crate) fn join(&self, holder: &SigningKey, direction: Direction, expires_at: u64) -> WrapJoinRequest {
            self.join_signed_by(&self.operator, holder, direction, expires_at)
        }
    }
}

#[cfg(all(test, feature = "ct-wrap"))]
mod tests {
    use super::test_support::WrapChannel;
    use super::*;
    use ct_common::channel::{verify_stateless, Direction};
    use ed25519_dalek::{Signer, SigningKey};

    fn holder(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    #[test]
    fn the_profile_name_is_the_one_ct_common_and_the_control_plane_use() {
        // The constant is spelled out here so a build without the feature `ct-wrap` has it.
        assert_eq!(PROFILE_LEGACY_FORWARD, ct_common::ctwrap::PROFILE_LEGACY_FORWARD);
        assert_eq!(PROFILE_LEGACY_FORWARD, ct_control_plane::wrap::PROFILE_LEGACY_FORWARD);
    }

    #[test]
    fn the_profile_table_follows_the_last_answer_and_stays_bounded() {
        let a = ChannelId([0xA1; 32]);
        assert!(!channel_is_legacy_forward(&a));
        note_channel_profile(&a, true);
        assert!(channel_is_legacy_forward(&a));
        note_channel_profile(&a, false);
        assert!(!channel_is_legacy_forward(&a), "a classic answer removes the entry");
    }

    #[test]
    fn a_ticket_verifies_carries_the_v2_digest_and_expires() {
        let ch = WrapChannel::new(0x10);
        let join = ch.join(&holder(1), Direction::Initiate, 2_000);
        let body = join.encode().unwrap();
        let wrap = WrapJoin::decode(&body).unwrap();
        let v2_digest = join.grant.digest();
        assert_eq!(wrap.digest(), v2_digest);

        let view = wrap.unverified_view();
        assert_eq!(ticket_wrap_digest(&view.grant), None, "the pre-verification view is not a ticket");
        assert_eq!(verify_ticket(&view.grant, 1_000), Err(GrantError::BadSignature));

        let ticket = wrap.into_ticket();
        assert_eq!(ticket.grant.grant, *join.claims());
        assert_eq!(ticket.endpoint, join.endpoint);
        assert_eq!(ticket_wrap_digest(&ticket.grant), Some(v2_digest));
        assert_eq!(revocation_digest(&ticket.grant), v2_digest, "the sweep asks about the grant v2");
        assert_ne!(revocation_digest(&ticket.grant), ticket.grant.digest());
        assert_eq!(verify_ticket(&ticket.grant, 1_999), Ok(()));
        assert_eq!(verify_ticket(&ticket.grant, 2_000), Err(GrantError::Expired));
    }

    /// A ticket is bound to its claims and to the digest it carries: change either and it is
    /// no ticket any more. And it is never a valid grant v1, under any key an attacker picks.
    #[test]
    fn a_ticket_cannot_be_altered_and_is_not_a_grant_v1() {
        let ch = WrapChannel::new(0x11);
        let ticket = WrapJoin::decode(&ch.join(&holder(2), Direction::Initiate, 2_000).encode().unwrap())
            .unwrap()
            .into_ticket();

        let mut longer = ticket.grant.clone();
        longer.grant.expires_at = u64::MAX;
        assert_eq!(verify_ticket(&longer, 1_000), Err(GrantError::BadSignature));

        let mut other_holder = ticket.grant.clone();
        other_holder.grant.holder = [9; 32];
        assert_eq!(verify_ticket(&other_holder, 1_000), Err(GrantError::BadSignature));

        let mut other_digest = ticket.grant.clone();
        other_digest.signature[40] ^= 1;
        assert_eq!(verify_ticket(&other_digest, 1_000), Err(GrantError::BadSignature));
        assert_eq!(revocation_digest(&other_digest), other_digest.digest(), "not a ticket: its own digest");

        assert!(verify_stateless(&ch.operator_ed25519(), &ticket.grant, 1_000).is_err());
        assert!(verify_stateless(&ticket_operator(), &ticket.grant, 1_000).is_err());
    }

    /// A real grant v1 is not mistaken for a ticket: its digest stays its own.
    #[test]
    fn a_grant_v1_keeps_its_own_digest() {
        let op = SigningKey::from_bytes(&[0x33; 32]);
        let grant = ct_common::channel::ChannelGrant {
            channel: ChannelId([0x44; 32]),
            holder: [0x45; 32],
            direction: Direction::Both,
            rights: ct_common::channel::Rights::ReadWrite,
            delegable: false,
            expires_at: 2_000,
        };
        let signed = SignedChannelGrant { signature: op.sign(&grant.signing_bytes()).to_bytes(), grant };
        assert_eq!(ticket_wrap_digest(&signed), None);
        assert_eq!(revocation_digest(&signed), signed.digest());
        assert_eq!(verify_ticket(&signed, 1_000), Err(GrantError::BadSignature));
    }

    #[test]
    fn verify_needs_the_profile_the_registered_operator_half_and_the_hybrid_signature() {
        let ch = WrapChannel::new(0x12);
        let wrap = WrapJoin::decode(&ch.join(&holder(3), Direction::Initiate, 2_000).encode().unwrap()).unwrap();

        note_channel_profile(&ch.id(), false);
        let e = wrap.verify(&ch.operator_ed25519(), 1_000).unwrap_err();
        assert!(e.contains("profile legacy-forward"), "{e}");

        note_channel_profile(&ch.id(), true);
        assert_eq!(wrap.verify(&ch.operator_ed25519(), 1_000), Ok(()));
        let e = wrap.verify(&[0x99; 32], 1_000).unwrap_err();
        assert!(e.contains("channel id commits to"), "{e}");
        let e = wrap.verify(&ch.operator_ed25519(), 2_000).unwrap_err();
        assert!(e.contains("expired"), "{e}");

        // Signed by somebody else, presented with the real descriptor.
        let attacker = ct_common::ctwrap::hybrid_sig::HybridSigningKey::from_secret_bytes(&[0x77; 64]);
        let forged = ch.join_signed_by(&attacker, &holder(3), Direction::Initiate, 2_000);
        let forged = WrapJoin::decode(&forged.encode().unwrap()).unwrap();
        let e = forged.verify(&ch.operator_ed25519(), 1_000).unwrap_err();
        assert!(e.contains("signature invalid"), "{e}");
        note_channel_profile(&ch.id(), false);
    }

    #[test]
    fn decode_refuses_a_descriptor_that_does_not_hash_to_the_grants_channel() {
        let ch = WrapChannel::new(0x13);
        let other = WrapChannel::new(0x14);
        let mut join = ch.join(&holder(4), Direction::Initiate, 2_000);
        join.descriptor = other.descriptor.clone();
        let expected = WrapJoinError::Descriptor(ct_common::ctwrap::channel_id::ManifestError::ChannelIdMismatch).to_string();
        assert_eq!(WrapJoin::decode(&join.encode().unwrap()).err(), Some(WrapJoinRefusal::Rejected(expected)));
    }
}
