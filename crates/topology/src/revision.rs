//! Revisions: the owner's delegate signs a numbered state; a reader that holds the previous
//! state accepts the next one or refuses it for one named reason.
//!
//! A revision commits to the topology (by hash), to the admissions the provider holds (by hash)
//! and to the sealed parts for the machines (by a root this crate treats as opaque). What a
//! provider may do with it is: store it, deliver it, hold it back. Everything else fails one
//! of the checks in [`accept`] or [`check_content`]; each check has a test that goes red when
//! the check is removed (`tests/chain.rs`).

use crate::canon::hash_bytes;
use crate::codec::{strictly_after, Dec, DecodeError, Enc, Meta};
use crate::compile::{compile, ChannelKey, Instances, Plan, Role, Slot};
use crate::genesis::{read_sig, sha, DelegationError, Genesis, KeyRole, SignedDelegation, TopologyId};
use crate::lease::MAX_LEASE_SECS;
use crate::model::{limits, Name, Topology};
use ct_common::ctwrap::hybrid_sig::{HybridSignature, HybridSigningKey};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const REVISION_DOMAIN: &[u8] = b"ct-topology/2 revision";
const REPAIR_DOMAIN: &[u8] = b"ct-topology/2 repair";
const HEAD_DOMAIN: &[u8] = b"ct-topology/2 head";
const ADMISSIONS_DOMAIN: &[u8] = b"ct-topology/2 admissions";
const CHECKPOINT_DOMAIN: &[u8] = b"ct-topology/2 checkpoint";
const STATE_DOMAIN: &[u8] = b"ct-topology/2 checkpoint state";
const SLICES_ROOT_DOMAIN: &[u8] = b"ct-topology/2 slices root";
const SLICE_LEAF_DOMAIN: &[u8] = b"ct-topology/2 slices root leaf";

/// Lines of one admission list; the same number [`crate::validate`] allows a topology to compile to.
pub const MAX_ADMISSIONS: usize = limits::MAX_ADMISSIONS;
/// Places a reader remembers. A place is never forgotten, so this bounds the state; only an
/// owner checkpoint can make room again.
pub const MAX_HOLDERS: usize = limits::MAX_ADMISSIONS;
pub const MAX_REVOKED: usize = 10_000;
/// The lease period an issuer writes when it has no reason for another (ADR-0029 D9).
pub const DEFAULT_LEASE_SECS: u64 = 24 * 3600;
/// Oldest checkpoint a reader that has seen nothing takes, unless its caller says otherwise.
pub const DEFAULT_MAX_CHECKPOINT_AGE_SECS: u64 = 30 * 24 * 3600;
pub const MAX_REPAIRS: usize = 256;
/// How far in the future a time stamp may lie (clock difference between machines).
pub const MAX_SKEW_SECS: u64 = 300;

/// An opaque 32-byte name of a channel or of a place. The provider reads admissions and must
/// not learn names of connections, nodes or services from them, so it only ever sees these.
pub type Ref = [u8; 32];

const NAME_KEY: &[u8] = b"ct-topology/2 name key";
const NAME_REF: &[u8] = b"ct-topology/2 name ref";

/// What a machine needs to compute the opaque name of one place or one channel of its own.
/// Derived from the naming secret of the topology, which only the owner side holds: a machine
/// that is handed its own keys cannot test names of other places or channels, not even
/// together with the provider, because without the master it has nothing to test them with.
pub type NameKey = [u8; 32];

fn derive(master: &[u8; 32], kind: u8, topology: &TopologyId, parts: &[&[u8]]) -> NameKey {
    let k = [kind];
    let mut all: Vec<&[u8]> = vec![master, &topology.0, &k];
    all.extend_from_slice(parts);
    sha(NAME_KEY, &all)
}

fn slot_bytes(s: &Slot) -> Vec<u8> {
    let mut e = Enc::new();
    e.str(s.node.as_str()).u16(s.index);
    e.finish()
}

/// The key of one place (a machine in the role of a node). `master` is the naming secret.
pub fn slot_key(topology: &TopologyId, master: &[u8; 32], s: &Slot) -> NameKey {
    derive(master, 1, topology, &[&slot_bytes(s)])
}

/// The key of one channel.
pub fn channel_key(topology: &TopologyId, master: &[u8; 32], k: &ChannelKey) -> NameKey {
    let init = k.initiator.as_ref().map(slot_bytes).unwrap_or_default();
    derive(master, 2, topology, &[k.connection.as_str().as_bytes(), &slot_bytes(&k.acceptor), &[k.initiator.is_some() as u8], &init])
}

/// The opaque name that goes with a key. One way: the name does not give the key away.
pub fn ref_of(key: &NameKey) -> Ref {
    sha(NAME_REF, &[key])
}

/// The opaque name of a place.
pub fn slot_ref(topology: &TopologyId, master: &[u8; 32], s: &Slot) -> Ref {
    ref_of(&slot_key(topology, master, s))
}

/// The opaque name of a channel.
pub fn channel_ref(topology: &TopologyId, master: &[u8; 32], k: &ChannelKey) -> Ref {
    ref_of(&channel_key(topology, master, k))
}

/// One line of the admission list the provider reads: this place may take this role on this
/// channel, held by the machine with this key, until `expires`. Opaque by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionRecord {
    pub channel: Ref,
    pub member: Ref,
    pub role: Role,
    /// Fingerprint of the holder key of the machine.
    pub holder: [u8; 32],
    pub expires: u64,
}

impl AdmissionRecord {
    fn order_key(&self) -> (Ref, Ref, u8) {
        (self.channel, self.member, role_byte(self.role))
    }
}

fn role_byte(r: Role) -> u8 {
    match r {
        Role::Initiate => 1,
        Role::Accept => 2,
    }
}

/// The admission list a plan needs, sorted as the canonical form wants it. `holder_of` names the
/// key of the machine in each place.
pub fn records_for(plan: &Plan, topology: &TopologyId, secret: &[u8; 32], holder_of: impl Fn(&Slot) -> [u8; 32], expires: u64) -> Vec<AdmissionRecord> {
    let mut v: Vec<AdmissionRecord> = plan
        .admissions()
        .into_iter()
        .map(|a| AdmissionRecord {
            channel: channel_ref(topology, secret, &a.channel),
            member: slot_ref(topology, secret, &a.member),
            role: a.role,
            holder: holder_of(&a.member),
            expires,
        })
        .collect();
    v.sort_by_key(|r| r.order_key());
    v
}

fn enc_record(e: &mut Enc, r: &AdmissionRecord) {
    e.raw(&r.channel).raw(&r.member).u8(role_byte(r.role)).raw(&r.holder).u64(r.expires);
}

fn dec_record(d: &mut Dec) -> Result<AdmissionRecord, DecodeError> {
    let channel = d.array::<32>()?;
    let member = d.array::<32>()?;
    let role = match d.u8()? {
        1 => Role::Initiate,
        2 => Role::Accept,
        _ => return Err(d.err("unknown admission role")),
    };
    let holder = d.array::<32>()?;
    let expires = d.u64()?;
    Ok(AdmissionRecord { channel, member, role, holder, expires })
}

/// The canonical bytes of an admission list (sorted, no repeats).
pub fn encode_admissions(list: &[AdmissionRecord]) -> Vec<u8> {
    let mut e = Enc::new();
    e.u32(list.len() as u32);
    for r in list {
        enc_record(&mut e, r);
    }
    e.finish()
}

pub fn decode_admissions(bytes: &[u8]) -> Result<Vec<AdmissionRecord>, DecodeError> {
    let mut d = Dec::new(bytes);
    let list = read_admissions(&mut d)?;
    d.finish()?;
    Ok(list)
}

fn read_admissions(d: &mut Dec) -> Result<Vec<AdmissionRecord>, DecodeError> {
    let n = d.count(MAX_ADMISSIONS, 105)?;
    let mut out: Vec<AdmissionRecord> = Vec::new();
    for i in 0..n {
        let r = d.within(format!("admission {i}"), dec_record)?;
        if let Some(p) = out.last() {
            if p.order_key() >= r.order_key() {
                return Err(d.err_at(&format!("admission {i}"), "admissions are not in strictly increasing order"));
            }
        }
        out.push(r);
    }
    Ok(out)
}

pub fn admissions_hash(list: &[AdmissionRecord]) -> [u8; 32] {
    sha(ADMISSIONS_DOMAIN, &[&encode_admissions(list)])
}

/// Two sealed objects for one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DuplicateSlot(pub [u8; 32]);

impl fmt::Display for DuplicateSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a place has more than one sealed slice")
    }
}

impl std::error::Error for DuplicateSlot {}

/// The one definition of [`RevisionBody::slices_root`]: the commitment of a revision to the sealed
/// slices that go with it, as `(place, sealed object)` pairs in any order.
///
/// - No slices: 32 zero bytes. A hash cannot be all zeros in practice, so the empty case never
///   collides with a root over slices.
/// - Otherwise `SHA-256` of a frame under the domain `ct-topology/2 slices root`: the number of
///   slices (`u64`, little endian), then, ordered by place (ascending, so the order the caller
///   passes them in does not matter), each place (32 bytes) and the leaf of its object. The leaf is
///   the hash of the object's exact bytes under its own domain `ct-topology/2 slices root leaf`.
///   Every part of the frame carries its length (see [`crate::genesis`]'s framing), so no two
///   different lists give the same bytes to hash.
/// - A place listed twice is an error: one revision has one slice per place.
///
/// **What this proves.** Whoever holds the revision and these objects can check that the objects
/// are exactly the set the issuer signed for this revision: none added, left out, swapped between
/// places, or changed by one bit (the bytes include the sealed header, the signature and the
/// padding). That is all a store needs to refuse a slice set that does not belong to the revision.
///
/// **What it does not prove.** That an object opens, that its content is right or honest, who
/// can read it, that every admitted holder has an object, that the places are admitted ones, or
/// that an object's header is true: for the last, `seal::verified_header` is the check, and it
/// verifies the author's signature. The root also says nothing about age; freshness comes from
/// the lease. It commits to bytes, not to meaning.
pub fn slices_root<B: AsRef<[u8]>>(slices: &[([u8; 32], B)]) -> Result<[u8; 32], DuplicateSlot> {
    if slices.is_empty() {
        return Ok([0; 32]);
    }
    let mut order: Vec<&([u8; 32], B)> = slices.iter().collect();
    order.sort_by_key(|s| s.0);
    if let Some(w) = order.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(DuplicateSlot(w[0].0));
    }
    let count = (order.len() as u64).to_le_bytes();
    let leaves: Vec<[u8; 32]> = order.iter().map(|(_, b)| sha(SLICE_LEAF_DOMAIN, &[b.as_ref()])).collect();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(1 + 2 * order.len());
    parts.push(&count);
    for (s, leaf) in order.iter().zip(&leaves) {
        parts.push(&s.0);
        parts.push(leaf);
    }
    Ok(sha(SLICES_ROOT_DOMAIN, &parts))
}

/// What the issuer signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionBody {
    pub meta: Meta,
    pub topology: TopologyId,
    pub epoch: u64,
    pub number: u64,
    /// Head hash of the revision before (zeros for number 1).
    pub prev: [u8; 32],
    /// [`Topology::hash`] of the topology this revision puts in force.
    pub topology_hash: [u8; 32],
    pub admissions_hash: [u8; 32],
    /// Root over the sealed parts, defined by [`slices_root`].
    pub slices_root: [u8; 32],
    /// Commitment to the list of providers the machines may use (zeros: none stated). The list
    /// itself is part of the sealed slices, not of the revision: the provider has no use for it,
    /// and the commitment keeps it from being swapped.
    pub providers_hash: [u8; 32],
    /// How long a freshness proof for this revision may be valid, from its `issued_at`.
    /// 1 to [`MAX_LEASE_SECS`]; [`DEFAULT_LEASE_SECS`] when the issuer has no other wish.
    pub lease_secs: u64,
    /// Fingerprints of holder keys that must never be admitted again. Only grows.
    pub revoked: Vec<[u8; 32]>,
    /// Fingerprint of the issuer key.
    pub issuer: [u8; 32],
    pub issued_at: u64,
}

impl RevisionBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        self.meta.put_head(&mut e);
        e.raw(&self.topology.0).u64(self.epoch).u64(self.number).raw(&self.prev).raw(&self.topology_hash);
        e.raw(&self.admissions_hash).raw(&self.slices_root).raw(&self.providers_hash).u64(self.lease_secs);
        e.u32(self.revoked.len() as u32);
        for r in &self.revoked {
            e.raw(r);
        }
        e.raw(&self.issuer).u64(self.issued_at);
        self.meta.put_tail(&mut e);
        e.finish()
    }

    /// What the next revision names as its predecessor and what a freshness proof names: the
    /// hash of the *body*, not of the signature. ML-DSA signatures are randomized, so two
    /// signatures over one body differ; the head must not.
    pub fn head_hash(&self) -> [u8; 32] {
        sha(HEAD_DOMAIN, &[&self.encode()])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRevision {
    pub body: RevisionBody,
    pub signature: HybridSignature,
}

impl SignedRevision {
    pub fn sign(issuer: &HybridSigningKey, body: RevisionBody, rnd: [u8; 32]) -> Self {
        let signature = issuer.sign_with_randomness(REVISION_DOMAIN, &body.encode(), rnd).expect("signing");
        SignedRevision { body, signature }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(&self.body.encode()).raw(&self.signature.encode());
        e.finish()
    }

    fn read(d: &mut Dec) -> Result<Self, DecodeError> {
        let head = Meta::read_head(d)?;
        let topology = TopologyId(d.array::<32>()?);
        let epoch = d.u64()?;
        let number = d.u64()?;
        let prev = d.array::<32>()?;
        let topology_hash = d.array::<32>()?;
        let admissions_hash = d.array::<32>()?;
        let slices_root = d.array::<32>()?;
        let providers_hash = d.array::<32>()?;
        let lease_secs = d.u64()?;
        let n = d.count(MAX_REVOKED, 32)?;
        let mut revoked: Vec<[u8; 32]> = Vec::new();
        for _ in 0..n {
            let r = d.array::<32>()?;
            if !strictly_after(&revoked.last().copied(), &r) {
                return Err(d.err("revoked keys are not in strictly increasing order"));
            }
            revoked.push(r);
        }
        let issuer = d.array::<32>()?;
        let issued_at = d.u64()?;
        let meta = Meta::read_tail(d, head)?;
        let signature = read_sig(d, "signature")?;
        Ok(SignedRevision {
            body: RevisionBody { meta, topology, epoch, number, prev, topology_hash, admissions_hash, slices_root, providers_hash, lease_secs, revoked, issuer, issued_at },
            signature,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let r = Self::read(&mut d)?;
        d.finish()?;
        Ok(r)
    }

    pub fn head_hash(&self) -> [u8; 32] {
        self.body.head_hash()
    }
}

/// The owner moves a place to a new holder key. Only the owner's key can sign this; an issuer
/// cannot, so a compromised issuer cannot put a machine of its own into a place. The key that
/// is replaced is revoked for good: the revision that carries the repair must list it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairBody {
    pub meta: Meta,
    pub topology: TopologyId,
    /// The place, by its opaque name.
    pub slot: Ref,
    pub old_holder: [u8; 32],
    pub new_holder: [u8; 32],
    /// The revision number this repair is valid for.
    pub number: u64,
}

impl RepairBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        self.meta.put_head(&mut e);
        e.raw(&self.topology.0).raw(&self.slot);
        e.raw(&self.old_holder).raw(&self.new_holder).u64(self.number);
        self.meta.put_tail(&mut e);
        e.finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRepair {
    pub body: RepairBody,
    pub signature: HybridSignature,
}

impl SignedRepair {
    pub fn sign(owner: &HybridSigningKey, body: RepairBody, rnd: [u8; 32]) -> Self {
        let signature = owner.sign_with_randomness(REPAIR_DOMAIN, &body.encode(), rnd).expect("signing");
        SignedRepair { body, signature }
    }

    fn read(d: &mut Dec) -> Result<Self, DecodeError> {
        let head = Meta::read_head(d)?;
        let topology = TopologyId(d.array::<32>()?);
        let slot = d.array::<32>()?;
        let old_holder = d.array::<32>()?;
        let new_holder = d.array::<32>()?;
        let number = d.u64()?;
        let meta = Meta::read_tail(d, head)?;
        let signature = read_sig(d, "signature")?;
        Ok(SignedRepair { body: RepairBody { meta, topology, slot, old_holder, new_holder, number }, signature })
    }
}

/// Everything the provider hands over for one revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub revision: SignedRevision,
    pub delegation: SignedDelegation,
    pub admissions: Vec<AdmissionRecord>,
    pub repairs: Vec<SignedRepair>,
}

impl Bundle {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&self.revision.encode()).bytes(&self.delegation.encode()).bytes(&encode_admissions(&self.admissions));
        e.u32(self.repairs.len() as u32);
        for r in &self.repairs {
            e.raw(&r.body.encode()).raw(&r.signature.encode());
        }
        e.finish()
    }

    /// Strict reader for a bundle from an untrusted control plane.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let max = 1 << 22;
        let revision = d.within("revision".into(), |d| {
            let b = d.bytes(max)?;
            SignedRevision::decode(b).map_err(|e| d.err_at(&e.at, e.reason))
        })?;
        let delegation = d.within("delegation".into(), |d| {
            let b = d.bytes(max)?;
            SignedDelegation::decode(b).map_err(|e| d.err_at(&e.at, e.reason))
        })?;
        let admissions = d.within("admissions".into(), |d| {
            let b = d.bytes(max)?;
            decode_admissions(b).map_err(|e| d.err_at(&e.at, e.reason))
        })?;
        let n = d.count(MAX_REPAIRS, 100)?;
        let mut repairs = Vec::new();
        for i in 0..n {
            repairs.push(d.within(format!("repair {i}"), SignedRepair::read)?);
        }
        d.finish()?;
        Ok(Bundle { revision, delegation, admissions, repairs })
    }
}

// ------------------------------------------------------------------------------ checkpoint

/// What a reader remembers about the places and the revoked keys at one point of the chain.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CheckpointState {
    pub holders: BTreeMap<Ref, [u8; 32]>,
    pub revoked: BTreeSet<[u8; 32]>,
}

impl CheckpointState {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u32(self.holders.len() as u32);
        for (slot, h) in &self.holders {
            e.raw(slot).raw(h);
        }
        e.u32(self.revoked.len() as u32);
        for r in &self.revoked {
            e.raw(r);
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let s = Self::read(&mut d)?;
        d.finish()?;
        Ok(s)
    }

    fn read(d: &mut Dec) -> Result<Self, DecodeError> {
        let n = d.count(MAX_HOLDERS, 64)?;
        let mut holders = BTreeMap::new();
        let mut last: Option<Ref> = None;
        for _ in 0..n {
            let slot = d.array::<32>()?;
            if !strictly_after(&last, &slot) {
                return Err(d.err("places are not in strictly increasing order"));
            }
            last = Some(slot);
            holders.insert(slot, d.array::<32>()?);
        }
        let m = d.count(MAX_REVOKED, 32)?;
        let mut revoked = BTreeSet::new();
        let mut last: Option<[u8; 32]> = None;
        for _ in 0..m {
            let r = d.array::<32>()?;
            if !strictly_after(&last, &r) {
                return Err(d.err("revoked keys are not in strictly increasing order"));
            }
            last = Some(r);
            revoked.insert(r);
        }
        Ok(CheckpointState { holders, revoked })
    }

    pub fn hash(&self) -> [u8; 32] {
        sha(STATE_DOMAIN, &[&self.encode()])
    }
}

/// The owner states: this is the line, from here on. It names the point it builds on (`number`,
/// `head`), the state at that point (by hash), and an epoch higher than any it replaces.
///
/// One record does three jobs. A reader on a branch the owner abandons (a revision signed by
/// a stolen issuer key) takes it and is back on the owner's line, with the places and revoked
/// keys the owner states, whatever the abandoned branch did to them. A reader that joins late,
/// or was away long, starts from it instead of replaying everything. And it is the way to
/// move to a new epoch when the chain forked, as a plain higher-epoch revision cannot continue
/// from a head the reader does not have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointBody {
    pub meta: Meta,
    pub topology: TopologyId,
    pub epoch: u64,
    /// The last revision of the line this record keeps (0 and zeros: none yet).
    pub number: u64,
    pub head: [u8; 32],
    /// [`CheckpointState::hash`] of the places and revoked keys at that point.
    pub state_hash: [u8; 32],
    /// The lease period that goes with that head, as its revision stated.
    pub lease_secs: u64,
    /// Until when the head counts as current without another word from an issuer: the owner
    /// states it, as the issuer's delegation does for a revision. A fresh checkpoint or a
    /// revision under a delegation that runs on extends it.
    pub current_until: u64,
    pub issued_at: u64,
}

impl CheckpointBody {
    pub fn hash(&self) -> [u8; 32] {
        sha(CHECKPOINT_DOMAIN, &[&self.encode()])
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        self.meta.put_head(&mut e);
        e.raw(&self.topology.0).u64(self.epoch).u64(self.number).raw(&self.head).raw(&self.state_hash).u64(self.lease_secs).u64(self.current_until).u64(self.issued_at);
        self.meta.put_tail(&mut e);
        e.finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCheckpoint {
    pub body: CheckpointBody,
    pub signature: HybridSignature,
}

impl SignedCheckpoint {
    pub fn sign(owner: &HybridSigningKey, body: CheckpointBody, rnd: [u8; 32]) -> Self {
        let signature = owner.sign_with_randomness(CHECKPOINT_DOMAIN, &body.encode(), rnd).expect("signing");
        SignedCheckpoint { body, signature }
    }

    fn read(d: &mut Dec) -> Result<Self, DecodeError> {
        let head = Meta::read_head(d)?;
        let topology = TopologyId(d.array::<32>()?);
        let epoch = d.u64()?;
        let number = d.u64()?;
        let h = d.array::<32>()?;
        let state_hash = d.array::<32>()?;
        let lease_secs = d.u64()?;
        let current_until = d.u64()?;
        let issued_at = d.u64()?;
        let meta = Meta::read_tail(d, head)?;
        let signature = read_sig(d, "signature")?;
        Ok(SignedCheckpoint { body: CheckpointBody { meta, topology, epoch, number, head: h, state_hash, lease_secs, current_until, issued_at }, signature })
    }
}

/// The signer side of the rule *one checkpoint per epoch*. Two owner-signed checkpoints of one
/// epoch with different content split readers for good (each keeps the first it saw), and the
/// only correction is a checkpoint of a higher epoch. This helper holds the state the rule
/// needs: the highest epoch ever signed. The caller **must store [`CheckpointSigner::highest`]
/// durably before it publishes the checkpoint**, and load it again before the next signing;
/// a signer that lost it must take an epoch above anything it may have signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointSigner {
    highest: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerError {
    /// An epoch not above the highest this signer has signed.
    EpochNotAbove { highest: u64 },
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignerError::EpochNotAbove { highest } => write!(f, "a checkpoint of epoch {highest} or above was signed already; raise the epoch"),
        }
    }
}

impl CheckpointSigner {
    pub fn new(highest_signed: Option<u64>) -> Self {
        CheckpointSigner { highest: highest_signed }
    }
    pub fn highest(&self) -> Option<u64> {
        self.highest
    }
    /// Sign, and remember the epoch. On error nothing was signed and nothing changed.
    pub fn sign(&mut self, owner: &HybridSigningKey, body: CheckpointBody, rnd: [u8; 32]) -> Result<SignedCheckpoint, SignerError> {
        if let Some(h) = self.highest {
            if body.epoch <= h {
                return Err(SignerError::EpochNotAbove { highest: h });
            }
        }
        self.highest = Some(body.epoch);
        Ok(SignedCheckpoint::sign(owner, body, rnd))
    }
}

/// A checkpoint with the state its hash covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointBundle {
    pub checkpoint: SignedCheckpoint,
    pub state: CheckpointState,
}

impl CheckpointBundle {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(&self.checkpoint.body.encode()).raw(&self.checkpoint.signature.encode()).bytes(&self.state.encode());
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let checkpoint = d.within("checkpoint".into(), SignedCheckpoint::read)?;
        let state = d.within("checkpoint state".into(), |d| {
            let b = d.bytes(1 << 22)?;
            CheckpointState::decode(b).map_err(|e| d.err_at(&e.at, e.reason))
        })?;
        d.finish()?;
        Ok(CheckpointBundle { checkpoint, state })
    }
}

// ------------------------------------------------------------------------------ the reader

/// Why a reader could not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartError {
    /// The genesis bytes are not a genesis this build reads.
    Genesis(DecodeError),
    /// They are one, but of another topology than the one the reader expects.
    NotTheExpectedTopology,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Genesis(e) => write!(f, "genesis: {e}"),
            StartError::NotTheExpectedTopology => f.write_str("the genesis is not the one of the expected topology id"),
        }
    }
}

impl std::error::Error for StartError {}

/// The caller's clock is behind the newest signed time this state has taken in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockBehind {
    pub seen: u64,
}

/// What a reader remembers between revisions. The fields are private: a state comes from
/// [`ChainState::start`] and from accepting things, never from a struct literal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainState {
    genesis: Genesis,
    epoch: u64,
    number: u64,
    head: [u8; 32],
    holders: BTreeMap<Ref, [u8; 32]>,
    revoked: BTreeSet<[u8; 32]>,
    last_issued: u64,
    seen: u64,
    lease_secs: u64,
    /// Fingerprint of the key that signed the head (zeros after a checkpoint).
    issuer: [u8; 32],
    /// The head counts as current at most until here: the end of its issuer's delegation, or
    /// what the owner stated in a checkpoint.
    current_until: u64,
    /// Epoch and body hash of the last checkpoint taken.
    last_checkpoint: Option<(u64, [u8; 32])>,
}

impl ChainState {
    /// First contact. The reader knows the id of the topology it wants from somewhere that is
    /// not the provider (the owner, an invitation); the provider supplies the genesis, and it
    /// counts only if it hashes to that id. There is no way to start without the expected id.
    pub fn start(expected: TopologyId, genesis_bytes: &[u8]) -> Result<Self, StartError> {
        let genesis = Genesis::decode(genesis_bytes).map_err(StartError::Genesis)?;
        if genesis.id() != expected {
            return Err(StartError::NotTheExpectedTopology);
        }
        Ok(ChainState {
            genesis,
            epoch: 0,
            number: 0,
            head: [0; 32],
            holders: BTreeMap::new(),
            revoked: BTreeSet::new(),
            last_issued: 0,
            seen: 0,
            lease_secs: DEFAULT_LEASE_SECS,
            issuer: [0; 32],
            current_until: 0,
            last_checkpoint: None,
        })
    }

    pub fn id(&self) -> TopologyId {
        self.genesis.id()
    }
    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn number(&self) -> u64 {
        self.number
    }
    pub fn head(&self) -> &[u8; 32] {
        &self.head
    }
    /// Holder key of each place, as last admitted. A place is never forgotten: giving it to
    /// another key needs a repair record, also after the machine was removed.
    pub fn holders(&self) -> &BTreeMap<Ref, [u8; 32]> {
        &self.holders
    }
    pub fn revoked(&self) -> &BTreeSet<[u8; 32]> {
        &self.revoked
    }
    /// The highest **signed** time this state has taken in (`issued_at` of accepted revisions,
    /// checkpoints and freshness proofs, each refused when it lies beyond the reader's clock plus
    /// [`MAX_SKEW_SECS`]). It never rises from the local clock, so a clock that jumps forward
    /// pins nothing. A clock set back past it (by more than the skew) is refused, and a clock
    /// held back inside the window of the last proof keeps that proof alive: whoever controls
    /// the machine's clock can do that, a provider cannot.
    pub fn seen(&self) -> u64 {
        self.seen
    }
    /// The time to use for a call given `now`: the caller's clock, but never below the highest
    /// signed time seen; a clock further behind it than [`MAX_SKEW_SECS`] is refused.
    pub fn clock(&self, now: u64) -> Result<u64, ClockBehind> {
        if now.saturating_add(MAX_SKEW_SECS) < self.seen { Err(ClockBehind { seen: self.seen }) } else { Ok(now.max(self.seen)) }
    }
    /// Until when the head counts as current at most, whatever proofs say.
    pub fn current_until(&self) -> u64 {
        self.current_until
    }
    /// Fingerprint of the issuer key of the head (zeros after a checkpoint).
    pub fn issuer(&self) -> &[u8; 32] {
        &self.issuer
    }
    pub(crate) fn advanced(&self, signed_at: u64) -> ChainState {
        ChainState { seen: self.seen.max(signed_at), ..self.clone() }
    }
    /// The lease period the head's revision allows.
    pub fn lease_secs(&self) -> u64 {
        self.lease_secs
    }
    /// Nothing accepted yet.
    pub fn is_fresh(&self) -> bool {
        self.number == 0 && self.epoch == 0 && self.head == [0; 32]
    }
    /// Places and revoked keys, in the form a checkpoint covers.
    pub fn snapshot(&self) -> CheckpointState {
        CheckpointState { holders: self.holders.clone(), revoked: self.revoked.clone() }
    }
    /// The value two readers exchange to compare their views (see [`Position`]).
    pub fn position(&self) -> Position {
        Position { topology: self.id(), epoch: self.epoch, number: self.number, head: self.head }
    }
}

/// Why a revision (or its content) was refused. Every variant is one check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainError {
    Delegation(DelegationError),
    WrongTopology,
    IssuerNotDelegate,
    BadSignature,
    /// The revision's epoch is not the epoch of the delegation that signed it.
    EpochNotDelegation,
    /// An epoch lower than one already seen: an old key set trying to speak again.
    EpochRegressed { seen: u64, got: u64 },
    NumberNotNext { expected: u64, got: u64 },
    /// The chain cannot go on: the number is at its last value.
    NumberOverflow,
    PrevMismatch,
    FromFuture,
    /// Dated before the revision it follows (beyond the clock difference allowed).
    BeforePrevious,
    /// `lease_secs` is 0 or above [`MAX_LEASE_SECS`].
    BadLeaseSecs,
    AdmissionsHashMismatch,
    /// More lines than one revision may carry, or more revoked keys.
    TooLarge,
    /// The reader would remember more places than it may.
    TooManyPlaces,
    /// The clock is set back past the newest signed time taken in (beyond the skew).
    ClockBehind(ClockBehind),
    /// One place with two holder keys inside one revision.
    HolderConflict(Ref),
    /// A place changed its holder key and no repair record from the owner covers it.
    RebindWithoutRepair(Ref),
    /// A repair record that is not signed by the owner, is for another revision or does not match.
    RepairInvalid(Ref),
    /// A repair record that no change of this revision needs.
    RepairUnused(Ref),
    /// A repair replaced a key and the revision does not list it as revoked.
    RepairKeyNotRevoked(Ref),
    /// A key that was revoked is admitted again, or the revoked list lost an entry.
    RevocationDropped,
    HolderRevoked(Ref),
    TopologyHashMismatch,
    TopologyInvalid(String),
    /// A line of the admission list that the signed topology does not grant. `connection` is
    /// set when the channel is one of the topology's (the line then has a wrong member or role).
    Widened { connection: Option<Name>, member: Ref, role: Role },
    /// A checkpoint of another epoch than a newer one: it would put the reader back.
    CheckpointNotNewer { have: u64, got: u64 },
    /// A reader that has seen nothing is offered a checkpoint older than it accepts.
    CheckpointTooOld,
    /// Two checkpoints of one epoch with different content: the owner signed twice. The
    /// reader keeps the first; only a checkpoint of a higher epoch corrects it.
    CheckpointConflict { epoch: u64, first: [u8; 32], second: [u8; 32] },
    CheckpointNotOwner,
    /// The state that came with a checkpoint is not the one its hash covers.
    CheckpointStateMismatch,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::Delegation(e) => write!(f, "{e}"),
            ChainError::WrongTopology => f.write_str("revision belongs to another topology"),
            ChainError::IssuerNotDelegate => f.write_str("revision was not signed by the delegated issuer key"),
            ChainError::BadSignature => f.write_str("revision signature does not verify"),
            ChainError::EpochNotDelegation => f.write_str("revision epoch differs from the epoch of its delegation"),
            ChainError::EpochRegressed { seen, got } => write!(f, "epoch {got} is lower than the epoch {seen} already seen"),
            ChainError::NumberNotNext { expected, got } => write!(f, "revision number {got}, expected {expected}"),
            ChainError::NumberOverflow => f.write_str("the revision number cannot go up any further"),
            ChainError::PrevMismatch => f.write_str("revision does not follow the current head"),
            ChainError::FromFuture => f.write_str("revision is dated in the future"),
            ChainError::BeforePrevious => f.write_str("revision is dated before the one it follows"),
            ChainError::BadLeaseSecs => write!(f, "lease_secs must be 1 to {MAX_LEASE_SECS}"),
            ChainError::AdmissionsHashMismatch => f.write_str("admissions do not match the revision"),
            ChainError::TooLarge => f.write_str("more admissions or revoked keys than a revision may carry"),
            ChainError::TooManyPlaces => f.write_str("more places than a reader remembers; only an owner checkpoint makes room"),
            ChainError::HolderConflict(s) => write!(f, "place {} has two holder keys", short(s)),
            ChainError::RebindWithoutRepair(s) => write!(f, "place {} got another holder key without a repair record of the owner", short(s)),
            ChainError::RepairInvalid(s) => write!(f, "repair record for place {} is not valid", short(s)),
            ChainError::RepairUnused(s) => write!(f, "repair record for place {} changes nothing", short(s)),
            ChainError::RepairKeyNotRevoked(s) => write!(f, "repair for place {} replaced a key that the revision does not list as revoked", short(s)),
            ChainError::RevocationDropped => f.write_str("a revoked key was dropped from the list"),
            ChainError::HolderRevoked(s) => write!(f, "place {} is held by a revoked key", short(s)),
            ChainError::TopologyHashMismatch => f.write_str("topology bytes do not match the revision"),
            ChainError::TopologyInvalid(m) => write!(f, "topology: {m}"),
            ChainError::Widened { connection, member, role } => match connection {
                Some(c) => write!(f, "admission of place {} as {role:?} on connection {c} is not in the signed topology", short(member)),
                None => write!(f, "admission of place {} as {role:?} on a channel the signed topology does not have", short(member)),
            },
            ChainError::CheckpointNotNewer { have, got } => write!(f, "checkpoint of epoch {got} does not replace epoch {have}"),
            ChainError::ClockBehind(_) => f.write_str("the clock is behind a signed time already taken in"),
            ChainError::CheckpointTooOld => f.write_str("checkpoint is older than a reader that has seen nothing accepts"),
            ChainError::CheckpointConflict { epoch, .. } => write!(f, "two different checkpoints of epoch {epoch}: the owner signed twice; a checkpoint of a higher epoch is the only correction"),
            ChainError::CheckpointNotOwner => f.write_str("checkpoint is not signed by the owner's key"),
            ChainError::CheckpointStateMismatch => f.write_str("checkpoint state does not match its hash"),
        }
    }
}

impl std::error::Error for ChainError {}

/// First bytes of an opaque name, for messages.
pub fn short(r: &Ref) -> String {
    r[..6].iter().map(|b| format!("{b:02x}")).collect()
}

fn lease_secs_ok(v: u64) -> bool {
    (1..=MAX_LEASE_SECS).contains(&v)
}

/// Accept the next revision, or say why not. Returns the new state; the old one is untouched.
///
/// This checks that the revision is a valid step of the chain the owner authorized. It does
/// **not** say that the revision is still the current one: that is what a freshness proof
/// ([`crate::lease::verify_lease`]) is for, and a reader acts on a head only with one.
/// The delegation is checked as of the revision's own date, not against `now`, so a reader
/// that replays history later still accepts what was valid when it was signed; the dates are
/// held to the order of the chain (never before the revision before, give or take the clock
/// difference), so an old key cannot slip a backdated revision in after newer ones. What a key
/// whose delegation has run out can still do is extend a head that was itself issued within its
/// delegation, with a date inside it; without a freshness proof that revision is not current.
pub fn accept(state: &ChainState, b: &Bundle, now: u64) -> Result<ChainState, ChainError> {
    let rev = &b.revision.body;
    let id = state.id();
    let now = state.clock(now).map_err(ChainError::ClockBehind)?;

    // Who signed: the owner delegated this key as issuer, and it was in force when the revision says it was made.
    b.delegation.verify(&state.genesis, KeyRole::Issuer, rev.issued_at).map_err(ChainError::Delegation)?;
    if rev.topology != id {
        return Err(ChainError::WrongTopology);
    }
    if rev.issuer != b.delegation.body.key.fingerprint() {
        return Err(ChainError::IssuerNotDelegate);
    }
    if b.delegation.body.key.verify(REVISION_DOMAIN, &rev.encode(), &b.revision.signature).is_err() {
        return Err(ChainError::BadSignature);
    }

    // Where it sits in the chain.
    if rev.epoch != b.delegation.body.epoch {
        return Err(ChainError::EpochNotDelegation);
    }
    if rev.epoch < state.epoch {
        return Err(ChainError::EpochRegressed { seen: state.epoch, got: rev.epoch });
    }
    let Some(next) = state.number.checked_add(1) else { return Err(ChainError::NumberOverflow) };
    if rev.number != next {
        return Err(ChainError::NumberNotNext { expected: next, got: rev.number });
    }
    if rev.prev != state.head {
        return Err(ChainError::PrevMismatch);
    }
    if rev.issued_at > now.saturating_add(MAX_SKEW_SECS) {
        return Err(ChainError::FromFuture);
    }
    if rev.issued_at.saturating_add(MAX_SKEW_SECS) < state.last_issued {
        return Err(ChainError::BeforePrevious);
    }
    if !lease_secs_ok(rev.lease_secs) {
        return Err(ChainError::BadLeaseSecs);
    }

    // What it admits.
    if b.admissions.len() > MAX_ADMISSIONS || rev.revoked.len() > MAX_REVOKED {
        return Err(ChainError::TooLarge);
    }
    if rev.admissions_hash != admissions_hash(&b.admissions) {
        return Err(ChainError::AdmissionsHashMismatch);
    }
    let mut now_holders: BTreeMap<Ref, [u8; 32]> = BTreeMap::new();
    for r in &b.admissions {
        match now_holders.insert(r.member, r.holder) {
            Some(prev) if prev != r.holder => return Err(ChainError::HolderConflict(r.member)),
            _ => {}
        }
    }

    // Revocations only grow, and nobody revoked is admitted.
    let revoked: BTreeSet<[u8; 32]> = rev.revoked.iter().copied().collect();
    if !state.revoked.is_subset(&revoked) {
        return Err(ChainError::RevocationDropped);
    }
    for (slot, h) in &now_holders {
        if revoked.contains(h) {
            return Err(ChainError::HolderRevoked(*slot));
        }
    }

    // A place that changes its key needs the owner, not the issuer, and the old key is gone for good.
    let mut used = BTreeSet::new();
    for (slot, h) in &now_holders {
        if let Some(old) = state.holders.get(slot) {
            if old != h {
                let repair = b.repairs.iter().find(|r| &r.body.slot == slot);
                let Some(r) = repair else { return Err(ChainError::RebindWithoutRepair(*slot)) };
                let ok = r.body.topology == id
                    && r.body.number == rev.number
                    && &r.body.old_holder == old
                    && &r.body.new_holder == h
                    && state.genesis.owner.verify(REPAIR_DOMAIN, &r.body.encode(), &r.signature).is_ok();
                if !ok {
                    return Err(ChainError::RepairInvalid(*slot));
                }
                if !revoked.contains(old) {
                    return Err(ChainError::RepairKeyNotRevoked(*slot));
                }
                used.insert(*slot);
            }
        }
    }
    for r in &b.repairs {
        if !used.contains(&r.body.slot) {
            return Err(ChainError::RepairUnused(r.body.slot));
        }
    }

    let mut holders = state.holders.clone();
    holders.extend(now_holders);
    if holders.len() > MAX_HOLDERS {
        return Err(ChainError::TooManyPlaces);
    }
    Ok(ChainState {
        genesis: state.genesis.clone(),
        epoch: rev.epoch,
        number: rev.number,
        head: b.revision.head_hash(),
        holders,
        revoked,
        last_issued: rev.issued_at.max(state.last_issued),
        seen: state.seen.max(rev.issued_at),
        lease_secs: rev.lease_secs,
        issuer: rev.issuer,
        current_until: b.delegation.body.not_after,
        last_checkpoint: state.last_checkpoint,
    })
}

/// Take the owner's checkpoint, with the default maximum age for a reader that has seen
/// nothing ([`DEFAULT_MAX_CHECKPOINT_AGE_SECS`]).
pub fn apply_checkpoint(state: &ChainState, c: &CheckpointBundle, now: u64) -> Result<ChainState, ChainError> {
    apply_checkpoint_with(state, c, now, DEFAULT_MAX_CHECKPOINT_AGE_SECS)
}

/// Take the owner's checkpoint: the state is replaced by the one it states, whatever the reader
/// held before. Only a newer epoch replaces a state (a reader that has seen nothing takes any,
/// if it is not older than `max_age_secs`): an old checkpoint replayed by a provider is refused,
/// and a checkpoint cannot be used to hold a reader at an epoch it already left. Revisions of
/// epochs below the checkpoint's are refused afterwards, so a stolen issuer key of an earlier
/// epoch is out for every reader that got this.
///
/// **One checkpoint per epoch.** If the reader has taken a checkpoint of this epoch and is
/// offered another with different content, the owner has signed twice: the reader keeps what
/// it has and answers [`ChainError::CheckpointConflict`], which is a report, not a choice.
/// Only a checkpoint of a higher epoch corrects it ([`CheckpointSigner`] keeps the owner's
/// side from doing it by accident).
pub fn apply_checkpoint_with(state: &ChainState, c: &CheckpointBundle, now: u64, max_age_secs: u64) -> Result<ChainState, ChainError> {
    let cp = &c.checkpoint.body;
    let now = state.clock(now).map_err(ChainError::ClockBehind)?;
    if cp.topology != state.id() {
        return Err(ChainError::WrongTopology);
    }
    if state.genesis.owner.verify(CHECKPOINT_DOMAIN, &cp.encode(), &c.checkpoint.signature).is_err() {
        return Err(ChainError::CheckpointNotOwner);
    }
    if c.state.hash() != cp.state_hash {
        return Err(ChainError::CheckpointStateMismatch);
    }
    if let Some((epoch, hash)) = state.last_checkpoint {
        if cp.epoch == epoch && cp.hash() != hash {
            return Err(ChainError::CheckpointConflict { epoch, first: hash, second: cp.hash() });
        }
    }
    if !state.is_fresh() && cp.epoch <= state.epoch {
        return Err(ChainError::CheckpointNotNewer { have: state.epoch, got: cp.epoch });
    }
    if state.is_fresh() && now.saturating_sub(cp.issued_at) > max_age_secs {
        return Err(ChainError::CheckpointTooOld);
    }
    if cp.issued_at > now.saturating_add(MAX_SKEW_SECS) {
        return Err(ChainError::FromFuture);
    }
    if !lease_secs_ok(cp.lease_secs) {
        return Err(ChainError::BadLeaseSecs);
    }
    if c.state.holders.len() > MAX_HOLDERS || c.state.revoked.len() > MAX_REVOKED {
        return Err(ChainError::TooLarge);
    }
    if let Some((slot, _)) = c.state.holders.iter().find(|(_, h)| c.state.revoked.contains(*h)) {
        return Err(ChainError::HolderRevoked(*slot));
    }
    Ok(ChainState {
        genesis: state.genesis.clone(),
        epoch: cp.epoch,
        number: cp.number,
        head: cp.head,
        holders: c.state.holders.clone(),
        revoked: c.state.revoked.clone(),
        last_issued: cp.issued_at,
        seen: state.seen.max(cp.issued_at),
        lease_secs: cp.lease_secs,
        issuer: [0; 32],
        current_until: cp.current_until,
        last_checkpoint: Some((cp.epoch, cp.hash())),
    })
}

/// Two owner-signed checkpoints of one epoch with different content: proof, for anybody who
/// holds the genesis, that the owner's key signed twice.
pub fn prove_checkpoint_conflict(genesis: &Genesis, a: &SignedCheckpoint, b: &SignedCheckpoint) -> Option<(u64, [[u8; 32]; 2])> {
    let ok = |c: &SignedCheckpoint| c.body.topology == genesis.id() && genesis.owner.verify(CHECKPOINT_DOMAIN, &c.body.encode(), &c.signature).is_ok();
    if ok(a) && ok(b) && a.body.epoch == b.body.epoch && a.body.hash() != b.body.hash() {
        Some((a.body.epoch, [a.body.hash(), b.body.hash()]))
    } else {
        None
    }
}

// ------------------------------------------------------------------------------ split views

/// The value two readers exchange to compare what they hold: the topology, the epoch and the
/// number and head of the last revision. Nothing in it is secret, and it is not signed: what it
/// proves is nothing, what it does is tell two readers whether they need to look closer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    pub topology: TopologyId,
    pub epoch: u64,
    pub number: u64,
    pub head: [u8; 32],
}

impl Position {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        Meta::default().put_head(&mut e);
        e.raw(&self.topology.0).u64(self.epoch).u64(self.number).raw(&self.head);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let (version, _) = Meta::read_head(&mut d)?;
        if version != crate::codec::FORMAT_VERSION {
            // There is no extension block here to carry what a newer version adds.
            return Err(d.err(crate::codec::NEWER_VERSION));
        }
        let topology = TopologyId(d.array::<32>()?);
        let epoch = d.u64()?;
        let number = d.u64()?;
        let head = d.array::<32>()?;
        d.finish()?;
        Ok(Position { topology, epoch, number, head })
    }
}

/// What two positions say about each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    Same,
    /// The peer is further along. Ask it for the bundles after your number: [`accept`] refuses
    /// the first one with `PrevMismatch` if your head is not on its chain, and that is a fork.
    PeerAhead,
    PeerBehind,
    /// Same number, different head: two views of one revision number. Exchange the signed
    /// revisions and ask [`classify_split`]; if they are of different epochs it is the
    /// abandoned branch of an earlier key set, and the owner's checkpoint settles it.
    Diverged,
    OtherTopology,
}

pub fn compare(mine: &Position, theirs: &Position) -> Relation {
    if mine.topology != theirs.topology {
        Relation::OtherTopology
    } else if mine.number == theirs.number {
        if mine.head == theirs.head { Relation::Same } else { Relation::Diverged }
    } else if mine.number < theirs.number {
        Relation::PeerAhead
    } else {
        Relation::PeerBehind
    }
}

/// Two revisions of one epoch and one number, with different contents, both signed by **one
/// and the same** key the owner delegated as issuer (and in force when the revisions say they
/// were made). A single key that signs two different contents for one number is equivocation:
/// an honest issuer never does it, and whoever holds the pair can show it to anybody who holds
/// the genesis. This includes a keeper that lost an upload and then signed different content:
/// **a keeper must store what it signed before it uploads it** (AP-15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EquivocationProof {
    pub topology: TopologyId,
    /// Fingerprint of the issuer key that signed both.
    pub issuer: [u8; 32],
    pub epoch: u64,
    pub number: u64,
    pub heads: [[u8; 32]; 2],
}

/// Two revisions of one epoch and one number signed by **two different** delegated issuer keys:
/// two keepers raced. It is a conflict the owner has to settle (a checkpoint of a higher
/// epoch), not proof against either key, because the owner delegated both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeeperRace {
    pub topology: TopologyId,
    pub epoch: u64,
    pub number: u64,
    pub issuers: [[u8; 32]; 2],
    pub heads: [[u8; 32]; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Split {
    Equivocation(EquivocationProof),
    KeeperRace(KeeperRace),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EquivocationError {
    /// A revision or its delegation does not hold: the first or second.
    NotAValidRevision(usize, ChainErrorKind),
    DifferentEpoch,
    DifferentNumber,
    /// Same content: one revision shown twice, or re-signed.
    SameRevision,
}

/// The part of [`ChainError`] a proof can fail on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainErrorKind {
    Delegation(DelegationError),
    WrongTopology,
    IssuerNotDelegate,
    BadSignature,
    EpochNotDelegation,
}

fn signed_by_issuer(g: &Genesis, rev: &SignedRevision, d: &SignedDelegation) -> Result<(), ChainErrorKind> {
    d.verify(g, KeyRole::Issuer, rev.body.issued_at).map_err(ChainErrorKind::Delegation)?;
    if rev.body.topology != g.id() {
        return Err(ChainErrorKind::WrongTopology);
    }
    if rev.body.issuer != d.body.key.fingerprint() {
        return Err(ChainErrorKind::IssuerNotDelegate);
    }
    if d.body.key.verify(REVISION_DOMAIN, &rev.body.encode(), &rev.signature).is_err() {
        return Err(ChainErrorKind::BadSignature);
    }
    if rev.body.epoch != d.body.epoch {
        return Err(ChainErrorKind::EpochNotDelegation);
    }
    Ok(())
}

/// What two signed revisions of one epoch and number are: equivocation of one key, or a race of
/// two keys. The heads are the hashes of the bodies, so a revision signed twice (different
/// randomness) is the same revision and neither.
pub fn classify_split(genesis: &Genesis, a: (&SignedRevision, &SignedDelegation), b: (&SignedRevision, &SignedDelegation)) -> Result<Split, EquivocationError> {
    signed_by_issuer(genesis, a.0, a.1).map_err(|k| EquivocationError::NotAValidRevision(0, k))?;
    signed_by_issuer(genesis, b.0, b.1).map_err(|k| EquivocationError::NotAValidRevision(1, k))?;
    if a.0.body.epoch != b.0.body.epoch {
        return Err(EquivocationError::DifferentEpoch);
    }
    if a.0.body.number != b.0.body.number {
        return Err(EquivocationError::DifferentNumber);
    }
    let heads = [a.0.head_hash(), b.0.head_hash()];
    if heads[0] == heads[1] {
        return Err(EquivocationError::SameRevision);
    }
    let (epoch, number, topology) = (a.0.body.epoch, a.0.body.number, genesis.id());
    let issuers = [a.0.body.issuer, b.0.body.issuer];
    Ok(if issuers[0] == issuers[1] {
        Split::Equivocation(EquivocationProof { topology, issuer: issuers[0], epoch, number, heads })
    } else {
        Split::KeeperRace(KeeperRace { topology, epoch, number, issuers, heads })
    })
}

/// For a reader that holds the topology in clear (the editor, the keeper): the admission list is
/// the one the revision commits to, the topology bytes are the ones it commits to, the topology
/// is valid, and no line of the list grants anything the topology does not. Returns the topology.
/// `secret` is the naming secret of the topology (see [`slot_ref`]).
pub fn check_content(
    rev: &RevisionBody,
    topology_bytes: &[u8],
    instances: &Instances,
    admissions: &[AdmissionRecord],
    secret: &[u8; 32],
) -> Result<Topology, ChainError> {
    if rev.admissions_hash != admissions_hash(admissions) {
        return Err(ChainError::AdmissionsHashMismatch);
    }
    if hash_bytes(topology_bytes) != rev.topology_hash {
        return Err(ChainError::TopologyHashMismatch);
    }
    let t = Topology::decode(topology_bytes).map_err(|e| ChainError::TopologyInvalid(e.to_string()))?;
    let plan = compile(&t, instances).map_err(|e| ChainError::TopologyInvalid(e.to_string()))?;
    let granted: BTreeSet<(Ref, Ref, u8)> = plan
        .admissions()
        .iter()
        .map(|a| (channel_ref(&rev.topology, secret, &a.channel), slot_ref(&rev.topology, secret, &a.member), role_byte(a.role)))
        .collect();
    let channels: BTreeMap<Ref, Name> = plan.channels.iter().map(|c| (channel_ref(&rev.topology, secret, &c.key), c.key.connection.clone())).collect();
    for r in admissions {
        if !granted.contains(&r.order_key()) {
            return Err(ChainError::Widened { connection: channels.get(&r.channel).cloned(), member: r.member, role: r.role });
        }
    }
    Ok(t)
}
