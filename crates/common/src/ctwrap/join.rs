//! Channel join request v2: how a member of a `legacy-forward` channel presents its grant v2
//! to the edge.
//!
//! The classic join ([`crate::channel::ChannelJoinRequest`]) is a 139-byte grant v1 followed
//! by the advertised endpoint, sent behind a `u16` length prefix that the edge bounds at
//! 1024. It is untouched. A grant v2 is 4672 bytes, so it travels in its own frame:
//!
//! ```text
//! u16-BE len ‖ "CTJ2" ‖ grant v2 (4672) ‖ channel descriptor (3302) ‖ endpoint (utf8, 1..=255)
//! ```
//!
//! `len` is therefore always in [`WRAP_JOIN_MIN_LEN`]`..=`[`WRAP_JOIN_MAX_LEN`]
//! (7979..=8233), a range no classic join can produce. The edge tells the two apart by that
//! length alone: everything at or below 1024 goes through the unchanged classic path, the
//! window above is a join v2, and every other length is refused as before. An edge that does
//! not know v2 answers `NO len-oob`, which the member reports as "this edge does not serve
//! `legacy-forward` channels".
//!
//! ## Why the descriptor travels with the grant
//!
//! A ct-wrap channel id is the hash of its descriptor ([`super::channel_id`]), and the
//! descriptor names the operator's hybrid key. The edge recomputes the id from the descriptor
//! in the request and verifies the grant's hybrid signature under the operator key *in that
//! descriptor*. It needs no hybrid key from the control plane, so a control plane (or a
//! database row) that names another operator cannot make the edge accept another signer:
//! a different operator key hashes to a different channel id, and the grant names the id.
//!
//! What this check is not: the end-to-end barrier. The edge admits and pairs; whether a peer
//! may speak on the channel is decided by the two ends
//! ([`super::grant::authorize_handshake_peer`]). The holder-possession proof the edge asks for
//! after this request is an Ed25519 signature, as for every channel.

use super::channel_id::{ManifestError, WrapChannelDescriptor};
use super::grant::{verify_grant_v2, GrantV2Error, SignedChannelGrantV2};
use super::wire::Reader;
use crate::channel::{ChannelGrant, UnixSeconds};

/// First four bytes of a join v2 body.
pub const WRAP_JOIN_MAGIC: &[u8; 4] = b"CTJ2";
/// Longest advertised endpoint in a join v2, in bytes.
pub const WRAP_JOIN_MAX_ENDPOINT: usize = 255;
/// Bytes of a join v2 body before the endpoint: magic, grant v2, descriptor.
pub const WRAP_JOIN_FIXED_LEN: usize = 4 + SignedChannelGrantV2::WIRE_LEN + WrapChannelDescriptor::WIRE_LEN;
/// Shortest join v2 body (a one-byte endpoint).
pub const WRAP_JOIN_MIN_LEN: usize = WRAP_JOIN_FIXED_LEN + 1;
/// Longest join v2 body.
pub const WRAP_JOIN_MAX_LEN: usize = WRAP_JOIN_FIXED_LEN + WRAP_JOIN_MAX_ENDPOINT;

/// Whether a join frame's length prefix announces a join v2. No classic join has such a
/// length (the classic bound is 1024).
pub fn is_wrap_join_len(len: usize) -> bool {
    (WRAP_JOIN_MIN_LEN..=WRAP_JOIN_MAX_LEN).contains(&len)
}

/// Why a join v2 was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapJoinError {
    /// Wire bytes malformed.
    Malformed,
    /// The descriptor is not a valid `legacy-forward` descriptor, or it does not hash to the
    /// channel the grant names.
    Descriptor(ManifestError),
    /// The grant's hybrid signature does not verify under the descriptor's operator, or the
    /// grant has expired.
    Grant(GrantV2Error),
}

impl std::fmt::Display for WrapJoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WrapJoinError::Malformed => write!(f, "join v2 bytes malformed"),
            WrapJoinError::Descriptor(e) => write!(f, "join v2 descriptor rejected: {e}"),
            WrapJoinError::Grant(e) => write!(f, "join v2 grant rejected: {e}"),
        }
    }
}

impl std::error::Error for WrapJoinError {}

/// A join v2: the member's grant v2, the descriptor of its channel and the endpoint it
/// advertises (same meaning as in the classic join, including the relay-only sentinel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapJoinRequest {
    /// The member's grant.
    pub grant: SignedChannelGrantV2,
    /// The descriptor the grant's channel id is the hash of.
    pub descriptor: WrapChannelDescriptor,
    /// The advertised endpoint.
    pub endpoint: String,
}

impl WrapJoinRequest {
    /// `"CTJ2" ‖ grant v2 ‖ descriptor ‖ endpoint`. `None` if the endpoint is empty or longer
    /// than [`WRAP_JOIN_MAX_ENDPOINT`].
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.endpoint.is_empty() || self.endpoint.len() > WRAP_JOIN_MAX_ENDPOINT {
            return None;
        }
        let mut out = Vec::with_capacity(WRAP_JOIN_FIXED_LEN + self.endpoint.len());
        out.extend_from_slice(WRAP_JOIN_MAGIC);
        out.extend_from_slice(&self.grant.encode());
        out.extend_from_slice(&self.descriptor.encode());
        out.extend_from_slice(self.endpoint.as_bytes());
        Some(out)
    }

    /// The frame a member writes on the join stream: `u16-BE len ‖ encode()`.
    pub fn frame(&self) -> Option<Vec<u8>> {
        let body = self.encode()?;
        let mut out = Vec::with_capacity(2 + body.len());
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(&body);
        Some(out)
    }

    /// Inverse of [`WrapJoinRequest::encode`]. Decoding proves nothing; call
    /// [`WrapJoinRequest::verify`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WrapJoinError> {
        const M: WrapJoinError = WrapJoinError::Malformed;
        if !is_wrap_join_len(bytes.len()) {
            return Err(M);
        }
        let mut r = Reader::new(bytes);
        if r.take(4) != Some(&WRAP_JOIN_MAGIC[..]) {
            return Err(M);
        }
        let grant =
            SignedChannelGrantV2::decode(r.take(SignedChannelGrantV2::WIRE_LEN).ok_or(M)?).map_err(|_| M)?;
        let descriptor =
            WrapChannelDescriptor::decode(r.take(WrapChannelDescriptor::WIRE_LEN).ok_or(M)?).map_err(|_| M)?;
        let endpoint = std::str::from_utf8(&bytes[WRAP_JOIN_FIXED_LEN..]).map_err(|_| M)?.to_string();
        Ok(Self { grant, descriptor, endpoint })
    }

    /// The v1-shaped claims of the grant: channel, holder, direction, rights, expiry.
    pub fn claims(&self) -> &ChannelGrant {
        &self.grant.grant.base
    }

    /// The cheap half of [`WrapJoinRequest::verify`]: the descriptor is a valid
    /// `legacy-forward` descriptor and hashes to the channel the grant names. One SHA-256, no
    /// signature check, so a verifier can run it before it spends anything on the request.
    pub fn verify_binding(&self) -> Result<(), WrapJoinError> {
        self.descriptor.verify_against(&self.grant.grant.base.channel).map_err(WrapJoinError::Descriptor)
    }

    /// Verify the request the way the edge does: the descriptor hashes to the grant's channel
    /// id, the operator in that descriptor signed the grant (Ed25519 **and** ML-DSA-65), and
    /// the grant has not expired. Says nothing about membership, revocation or possession of
    /// the holder key; the edge checks those separately, as for a classic join.
    pub fn verify(&self, now: UnixSeconds) -> Result<(), WrapJoinError> {
        self.verify_binding()?;
        verify_grant_v2(&self.descriptor.operator, &self.grant, now).map_err(WrapJoinError::Grant)
    }
}

/// Present a join v2 on `conn` and complete the edge's possession handshake, signing the
/// edge's challenge with `holder` (whose public key must be the grant's holder). The QUIC
/// leg of a `legacy-forward` member, the counterpart of
/// [`crate::channel_quic::present_channel_join_quic`] for a grant v2: one bi-stream, the
/// optional phase preamble, the join v2 frame, challenge and signature, the edge's ack.
///
/// The exchange is the shared one ([`crate::channel_wire::io::present_join_body_on_stream`]);
/// only the body differs. An edge that does not serve `legacy-forward` channels refuses the
/// frame by its length (`len-oob`), which arrives here as `Refused`.
///
/// The ack's peer material (endpoint, Noise key, attestation) is not what a member of the
/// profile authenticates its peer with: that is the `ct-e2e/1` handshake against the keys
/// the channel id commits to and the grant v2 names. It is returned as the edge sent it.
#[cfg(not(target_arch = "wasm32"))]
pub async fn present_wrap_join_quic(
    conn: &quinn::Connection,
    request: &WrapJoinRequest,
    holder: &ed25519_dalek::SigningKey,
    phase_marker: Option<u8>,
) -> Result<crate::channel_wire::ChannelJoinOutcome, Box<dyn std::error::Error + Send + Sync>> {
    use crate::channel_wire::io::{present_join_body_on_stream, ADMISSION_EXCHANGE_TIMEOUT};
    let body = request.encode().ok_or("join v2: the endpoint is empty or too long")?;
    let (send, recv) = tokio::time::timeout(ADMISSION_EXCHANGE_TIMEOUT, conn.open_bi())
        .await
        .map_err(|_| "join v2: open_bi stalled after connect")??;
    // finish_send_after_sig = true: quinn's per-stream finish, as on every QUIC join leg.
    present_join_body_on_stream(send, recv, &body, holder, ADMISSION_EXCHANGE_TIMEOUT, true, phase_marker, false).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{ChannelId, Direction, Rights, SignedChannelGrant};
    use crate::ctwrap::channel_id::{edge_ca_list_hash, PolicyFlags};
    use crate::ctwrap::e2e::SUITE_ID_E2E1;
    use crate::ctwrap::grant::ChannelGrantV2;
    use crate::ctwrap::hybrid_sig::{HybridSigError, HybridSigningKey};
    use crate::ctwrap::mlkem::MlKemKeypair;
    use rand::SeedableRng;

    fn rng(n: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([n; 32])
    }

    fn operator(n: u8) -> HybridSigningKey {
        HybridSigningKey::from_secret_bytes(&[n; 64])
    }

    fn descriptor(op: &HybridSigningKey, policy: PolicyFlags) -> WrapChannelDescriptor {
        WrapChannelDescriptor {
            operator: op.public().clone(),
            suite: SUITE_ID_E2E1,
            policy,
            holder: [0x21; 32],
            noise: [0x22; 32],
            mlkem: MlKemKeypair::from_seed(&[0x23; 64]).public().clone(),
            edge_ca_hash: edge_ca_list_hash(&[b"ca".to_vec()]),
            salt: [0x24; 32],
        }
    }

    fn request(op: &HybridSigningKey, d: &WrapChannelDescriptor, channel: ChannelId, expires_at: u64) -> WrapJoinRequest {
        let claims = ChannelGrantV2 {
            base: ChannelGrant {
                channel,
                holder: [0x31; 32],
                direction: Direction::Initiate,
                rights: Rights::ReadWrite,
                delegable: false,
                expires_at,
            },
            noise_pubkey: [0x32; 32],
            holder_mlkem: MlKemKeypair::from_seed(&[0x33; 64]).public().clone(),
        };
        WrapJoinRequest {
            grant: SignedChannelGrantV2::sign(claims, op, &mut rng(1)).unwrap(),
            descriptor: d.clone(),
            endpoint: "relay-only".to_string(),
        }
    }

    fn good() -> WrapJoinRequest {
        let op = operator(0x51);
        let d = descriptor(&op, PolicyFlags::legacy_forward(false));
        request(&op, &d, d.channel_id(), 2_000)
    }

    #[test]
    fn a_join_v2_round_trips_and_its_length_is_in_the_v2_window() {
        let req = good();
        let body = req.encode().unwrap();
        assert_eq!(WRAP_JOIN_FIXED_LEN, 7978);
        assert_eq!(body.len(), WRAP_JOIN_FIXED_LEN + "relay-only".len());
        assert!(is_wrap_join_len(body.len()));
        assert_eq!(WrapJoinRequest::decode(&body).unwrap(), req);
        let frame = req.frame().unwrap();
        assert_eq!(u16::from_be_bytes([frame[0], frame[1]]) as usize, body.len());
        assert_eq!(&frame[2..], &body[..]);
        assert_eq!(req.verify(1_999), Ok(()));
    }

    /// The edge separates classic and v2 joins by the length prefix alone. The two ranges
    /// must not touch: a classic join is at most 1024 bytes, and the first byte of a v2
    /// length prefix is never 0xFF (the optional phase marker of the QUIC join).
    #[test]
    fn the_v2_length_window_cannot_be_a_classic_join_or_a_phase_marker() {
        assert!(WRAP_JOIN_MIN_LEN > 1024);
        assert!(WRAP_JOIN_MAX_LEN <= u16::MAX as usize);
        for len in [0usize, 1, SignedChannelGrant::WIRE_LEN + 1, 1024, 1025, WRAP_JOIN_FIXED_LEN] {
            assert!(!is_wrap_join_len(len), "{len}");
        }
        assert!(!is_wrap_join_len(WRAP_JOIN_MAX_LEN + 1));
        for len in [WRAP_JOIN_MIN_LEN, WRAP_JOIN_MAX_LEN] {
            assert!(is_wrap_join_len(len));
            assert_ne!((len as u16).to_be_bytes()[0], 0xFF);
        }
    }

    #[test]
    fn empty_or_oversized_endpoints_do_not_encode_and_bad_bytes_do_not_decode() {
        let mut req = good();
        req.endpoint = String::new();
        assert_eq!(req.encode(), None);
        req.endpoint = "x".repeat(WRAP_JOIN_MAX_ENDPOINT + 1);
        assert_eq!(req.encode(), None);
        req.endpoint = "x".repeat(WRAP_JOIN_MAX_ENDPOINT);
        assert_eq!(req.encode().unwrap().len(), WRAP_JOIN_MAX_LEN);

        let body = good().encode().unwrap();
        let mut wrong_magic = body.clone();
        wrong_magic[0] = b'X';
        assert_eq!(WrapJoinRequest::decode(&wrong_magic), Err(WrapJoinError::Malformed));
        assert_eq!(WrapJoinRequest::decode(&body[..WRAP_JOIN_FIXED_LEN]), Err(WrapJoinError::Malformed));
        let mut bad_utf8 = body.clone();
        *bad_utf8.last_mut().unwrap() = 0xFF;
        assert_eq!(WrapJoinRequest::decode(&bad_utf8), Err(WrapJoinError::Malformed));
        // A grant v1 where the grant v2 belongs is not a join v2.
        assert_eq!(WrapJoinRequest::decode(&[0u8; 200]), Err(WrapJoinError::Malformed));
    }

    /// G20, edge side: whoever writes rows into the control plane's database still has no
    /// operator key. A grant signed by another operator fails whichever descriptor it comes
    /// with: the real one (wrong signer) or the attacker's own (wrong channel id).
    #[test]
    fn a_grant_from_another_operator_fails_with_either_descriptor() {
        let real_op = operator(0x51);
        let real = descriptor(&real_op, PolicyFlags::legacy_forward(false));
        let attacker_op = operator(0x66);

        let with_real_descriptor = request(&attacker_op, &real, real.channel_id(), 2_000);
        assert!(matches!(
            with_real_descriptor.verify(1_000),
            Err(WrapJoinError::Grant(GrantV2Error::BadSignature(_)))
        ));

        let own = descriptor(&attacker_op, PolicyFlags::legacy_forward(false));
        let with_own_descriptor = request(&attacker_op, &own, real.channel_id(), 2_000);
        assert_eq!(
            with_own_descriptor.verify(1_000),
            Err(WrapJoinError::Descriptor(ManifestError::ChannelIdMismatch))
        );
        assert_eq!(with_own_descriptor.verify_binding(), Err(WrapJoinError::Descriptor(ManifestError::ChannelIdMismatch)));
    }

    /// A descriptor with `pq=required` cleared is a different channel and not a
    /// `legacy-forward` descriptor at all: refused before any signature is looked at.
    #[test]
    fn a_descriptor_without_the_profile_policy_is_refused() {
        let op = operator(0x51);
        let weak = descriptor(
            &op,
            PolicyFlags::from_bits(PolicyFlags::LEGACY_FORWARD_REQUIRED & !PolicyFlags::PQ_REQUIRED),
        );
        let req = request(&op, &weak, weak.channel_id(), 2_000);
        assert_eq!(req.verify_binding(), Err(WrapJoinError::Descriptor(ManifestError::PolicyTooWeak)));
        assert_eq!(req.verify(1_000), Err(WrapJoinError::Descriptor(ManifestError::PolicyTooWeak)));
    }

    #[test]
    fn an_expired_grant_and_a_grant_with_one_broken_signature_half_are_refused() {
        let req = good();
        assert_eq!(req.verify(2_000), Err(WrapJoinError::Grant(GrantV2Error::Expired)));

        // Flip one byte in the Ed25519 half, then one in the ML-DSA half: both must hold.
        let body = req.encode().unwrap();
        let sig_at = 4 + SignedChannelGrantV2::WIRE_LEN - crate::ctwrap::hybrid_sig::HybridSignature::WIRE_LEN;
        for (offset, want) in [(1 + 5, HybridSigError::Ed25519Invalid), (1 + 64 + 100, HybridSigError::MlDsaInvalid)] {
            let mut tampered = body.clone();
            tampered[sig_at + offset] ^= 0x01;
            let got = WrapJoinRequest::decode(&tampered).unwrap().verify(1_000);
            assert_eq!(got, Err(WrapJoinError::Grant(GrantV2Error::BadSignature(want))), "offset {offset}");
        }
    }
}
