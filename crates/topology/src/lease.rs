//! The freshness proof: "revision N is still the current one", valid for a stated time.
//!
//! The provider can only stop delivering new proofs; it cannot lengthen one. A reader that
//! holds the chain state accepts a proof only for exactly its head, and only until the earliest
//! of: the `valid_until` the signer wrote, the period the *revision* allows (`lease_secs`, signed
//! by the issuer, capped at [`MAX_LEASE_SECS`]) counted from `issued_at`, and the end of the
//! delegation of the lease key. A proof never outlives the key that signed it.

use crate::codec::{Dec, DecodeError, Enc, Meta};
use crate::genesis::{read_sig, DelegationError, KeyRole, SignedDelegation, TopologyId};
use crate::revision::{ChainState, MAX_SKEW_SECS};
use ct_common::ctwrap::hybrid_sig::{HybridSignature, HybridSigningKey};

const LEASE_DOMAIN: &[u8] = b"ct-topology/2 lease";

/// Longest a proof may be valid: 7 days (decision E3).
pub const MAX_LEASE_SECS: u64 = 7 * 24 * 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub meta: Meta,
    pub topology: TopologyId,
    pub epoch: u64,
    pub number: u64,
    /// Head hash of revision `number`.
    pub head: [u8; 32],
    pub issued_at: u64,
    pub valid_until: u64,
}

impl Lease {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        self.meta.put_head(&mut e);
        e.raw(&self.topology.0).u64(self.epoch).u64(self.number).raw(&self.head).u64(self.issued_at).u64(self.valid_until);
        self.meta.put_tail(&mut e);
        e.finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedLease {
    pub body: Lease,
    pub signature: HybridSignature,
}

impl SignedLease {
    pub fn sign(key: &HybridSigningKey, body: Lease, rnd: [u8; 32]) -> Self {
        let signature = key.sign_with_randomness(LEASE_DOMAIN, &body.encode(), rnd).expect("signing");
        SignedLease { body, signature }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(&self.body.encode()).raw(&self.signature.encode());
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let hd = Meta::read_head(&mut d)?;
        let topology = TopologyId(d.array::<32>()?);
        let epoch = d.u64()?;
        let number = d.u64()?;
        let head = d.array::<32>()?;
        let issued_at = d.u64()?;
        let valid_until = d.u64()?;
        let meta = Meta::read_tail(&mut d, hd)?;
        let signature = read_sig(&mut d, "signature")?;
        d.finish()?;
        Ok(SignedLease { body: Lease { meta, topology, epoch, number, head, issued_at, valid_until }, signature })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseError {
    Delegation(DelegationError),
    WrongTopology,
    /// The delegation's epoch is not the epoch the reader follows.
    EpochNotCurrent,
    BadSignature,
    /// The proof is for another revision than the head the reader holds.
    NotTheHead,
    FromFuture,
    /// The clock is set back past a signed time already taken in (carries that time).
    ClockBehind(u64),
    /// `valid_until` is not after `issued_at`, or the period is over 7 days.
    BadPeriod,
    /// The renewal is not a delegation of the key and epoch that signed the head.
    RenewalNotForTheHead,
    Expired,
}

impl std::fmt::Display for LeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            LeaseError::Delegation(e) => return write!(f, "{e}"),
            LeaseError::WrongTopology => "freshness proof is for another topology",
            LeaseError::EpochNotCurrent => "freshness proof is signed under another epoch than the current one",
            LeaseError::BadSignature => "freshness proof signature does not verify",
            LeaseError::NotTheHead => "freshness proof is not for the current head",
            LeaseError::ClockBehind(_) => "the clock is behind a signed time already taken in",
            LeaseError::FromFuture => "freshness proof is dated in the future",
            LeaseError::BadPeriod => "freshness proof has an impossible period",
            LeaseError::RenewalNotForTheHead => "issuer renewal is not for the key and epoch of the head",
            LeaseError::Expired => "freshness proof has run out, or the issuer of the head has no delegation in force",
        })
    }
}

impl std::error::Error for LeaseError {}

/// A valid proof: until when the head counts as current, and the state with the time advanced
/// (keep it: the highest time seen is part of it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub until: u64,
    pub state: ChainState,
}

/// Is `lease` a valid proof at `now` that the reader's head is current? On success returns the
/// time at which the reader must stop treating the head as current, and the advanced state.
///
/// A head counts as current only while **both** its lease signer and its issuer have a
/// delegation in force: the end is the earliest of the signer's `valid_until`, the period the
/// revision allows, the end of the lease key's delegation, and the end of the issuer's
/// delegation (`state.current_until()`). `issuer_renewal` may extend the last: a delegation
/// of the same key under the same epoch, signed by the owner (the owner renews instead of
/// replacing the key). Without it, an issuer key whose delegation ran out stops the head being
/// current; the owner or a new issuer then signs the next revision, or the owner a checkpoint.
/// History is not affected: revisions are still checked as of their own place in the chain.
///
/// See [`ChainState::clock`] for how `now` is used: a clock a little behind what the state has
/// seen does not revive an old proof, a clock far behind is taken as the truth.
pub fn verify_lease(state: &ChainState, lease: &SignedLease, delegation: &SignedDelegation, issuer_renewal: Option<&SignedDelegation>, now: u64) -> Result<Verified, LeaseError> {
    let l = &lease.body;
    let now = state.clock(now).map_err(|c| LeaseError::ClockBehind(c.seen))?;
    delegation.verify(state.genesis(), KeyRole::Lease, now).map_err(LeaseError::Delegation)?;
    if l.topology != state.id() {
        return Err(LeaseError::WrongTopology);
    }
    if delegation.body.epoch != state.epoch() {
        return Err(LeaseError::EpochNotCurrent);
    }
    if l.epoch != state.epoch() {
        return Err(LeaseError::EpochNotCurrent);
    }
    if delegation.body.key.verify(LEASE_DOMAIN, &l.encode(), &lease.signature).is_err() {
        return Err(LeaseError::BadSignature);
    }
    if l.number != state.number() {
        return Err(LeaseError::NotTheHead);
    }
    if l.head != *state.head() {
        return Err(LeaseError::NotTheHead);
    }
    if l.issued_at > now.saturating_add(MAX_SKEW_SECS) {
        return Err(LeaseError::FromFuture);
    }
    if l.valid_until <= l.issued_at {
        return Err(LeaseError::BadPeriod);
    }
    if l.valid_until - l.issued_at > MAX_LEASE_SECS {
        return Err(LeaseError::BadPeriod);
    }
    let mut issuer_end = state.current_until();
    if let Some(r) = issuer_renewal {
        r.verify(state.genesis(), KeyRole::Issuer, now).map_err(LeaseError::Delegation)?;
        if r.body.key.fingerprint() != *state.issuer() || r.body.epoch != state.epoch() {
            return Err(LeaseError::RenewalNotForTheHead);
        }
        issuer_end = issuer_end.max(r.body.not_after);
    }
    let end = l.valid_until.min(l.issued_at.saturating_add(state.lease_secs().min(MAX_LEASE_SECS))).min(delegation.body.not_after).min(issuer_end);
    if now >= end {
        return Err(LeaseError::Expired);
    }
    Ok(Verified { until: end, state: state.advanced(l.issued_at) })
}
