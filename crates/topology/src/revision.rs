//! Revisions: the owner's delegate signs a numbered state; a reader that holds the previous
//! state accepts the next one or refuses it for one named reason.
//!
//! A revision commits to the topology (by hash), to the admissions the provider holds (by hash)
//! and to the sealed parts for the machines (by a root this crate treats as opaque). What a
//! provider may do with it is: store it, deliver it, hold it back. Everything else fails one
//! of the checks in [`accept`] or [`check_content`]; each check has a test that goes red when
//! the check is removed (`tests/chain.rs`).

use crate::canon::hash_bytes;
use crate::codec::{strictly_after, Dec, DecodeError, Enc};
use crate::compile::{compile, Admission, ChannelKey, Instances, Role, Slot};
use crate::genesis::{read_sig, sha, DelegationError, Genesis, KeyRole, SignedDelegation, TopologyId};
use crate::model::{limits, Name, Topology};
use ct_common::ctwrap::hybrid_sig::{HybridSignature, HybridSigningKey};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const REVISION_DOMAIN: &[u8] = b"ct-topology/2 revision";
const REPAIR_DOMAIN: &[u8] = b"ct-topology/2 repair";
const HEAD_DOMAIN: &[u8] = b"ct-topology/2 head";
const ADMISSIONS_DOMAIN: &[u8] = b"ct-topology/2 admissions";

pub const MAX_ADMISSIONS: usize = 20_000;
pub const MAX_REVOKED: usize = 10_000;
pub const MAX_REPAIRS: usize = 256;
/// How far in the future a time stamp may lie (clock difference between machines).
pub const MAX_SKEW_SECS: u64 = 300;

fn enc_slot(e: &mut Enc, s: &Slot) {
    e.str(s.node.as_str()).u16(s.index);
}

fn dec_slot(d: &mut Dec) -> Result<Slot, DecodeError> {
    let n = d.str(limits::MAX_NAME_LEN)?;
    let node = Name::new(n).map_err(|_| d.err("slot names an invalid node"))?;
    Ok(Slot { node, index: d.u16()? })
}

/// One line of the admission list the provider reads, with the key of the machine that holds
/// the place and when the line runs out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionRecord {
    pub admission: Admission,
    /// Fingerprint of the holder key of the machine.
    pub holder: [u8; 32],
    pub expires: u64,
}

fn enc_record(e: &mut Enc, r: &AdmissionRecord) {
    let a = &r.admission;
    e.str(a.channel.connection.as_str());
    enc_slot(e, &a.channel.acceptor);
    match &a.channel.initiator {
        Some(i) => {
            e.u8(1);
            enc_slot(e, i);
        }
        None => {
            e.u8(0);
        }
    }
    enc_slot(e, &a.member);
    e.u8(match a.role {
        Role::Initiate => 1,
        Role::Accept => 2,
    });
    e.raw(&r.holder).u64(r.expires);
}

fn dec_record(d: &mut Dec) -> Result<AdmissionRecord, DecodeError> {
    let c = d.str(limits::MAX_NAME_LEN)?;
    let connection = Name::new(c).map_err(|_| d.err("admission names an invalid connection"))?;
    let acceptor = dec_slot(d)?;
    let initiator = if d.flag()? { Some(dec_slot(d)?) } else { None };
    let member = dec_slot(d)?;
    let role = match d.u8()? {
        1 => Role::Initiate,
        2 => Role::Accept,
        _ => return Err(d.err("unknown admission role")),
    };
    let holder = d.array::<32>()?;
    let expires = d.u64()?;
    Ok(AdmissionRecord { admission: Admission { channel: ChannelKey { connection, acceptor, initiator }, member, role }, holder, expires })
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
    let n = d.count(MAX_ADMISSIONS, 40)?;
    let mut out: Vec<AdmissionRecord> = Vec::new();
    for i in 0..n {
        let r = d.within(format!("admission {i}"), dec_record)?;
        if let Some(p) = out.last() {
            if p.admission >= r.admission {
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

/// What the issuer signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionBody {
    pub topology: TopologyId,
    pub epoch: u64,
    pub number: u64,
    /// Head hash of the revision before (zeros for number 1).
    pub prev: [u8; 32],
    /// [`Topology::hash`] of the topology this revision puts in force.
    pub topology_hash: [u8; 32],
    pub admissions_hash: [u8; 32],
    /// Root over the sealed parts (AP-12); opaque here.
    pub slices_root: [u8; 32],
    /// Fingerprints of holder keys that must never be admitted again. Only grows.
    pub revoked: Vec<[u8; 32]>,
    /// Fingerprint of the issuer key.
    pub issuer: [u8; 32],
    pub issued_at: u64,
}

impl RevisionBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(&self.topology.0).u64(self.epoch).u64(self.number).raw(&self.prev).raw(&self.topology_hash);
        e.raw(&self.admissions_hash).raw(&self.slices_root);
        e.u32(self.revoked.len() as u32);
        for r in &self.revoked {
            e.raw(r);
        }
        e.raw(&self.issuer).u64(self.issued_at);
        e.finish()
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
        let topology = TopologyId(d.array::<32>()?);
        let epoch = d.u64()?;
        let number = d.u64()?;
        let prev = d.array::<32>()?;
        let topology_hash = d.array::<32>()?;
        let admissions_hash = d.array::<32>()?;
        let slices_root = d.array::<32>()?;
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
        let signature = read_sig(d, "signature")?;
        Ok(SignedRevision { body: RevisionBody { topology, epoch, number, prev, topology_hash, admissions_hash, slices_root, revoked, issuer, issued_at }, signature })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let r = Self::read(&mut d)?;
        d.finish()?;
        Ok(r)
    }

    /// The hash the next revision names as its predecessor. Covers the signature.
    pub fn head_hash(&self) -> [u8; 32] {
        sha(HEAD_DOMAIN, &[&self.encode()])
    }
}

/// The owner moves a place to a new holder key. Only the owner's key can sign this; an issuer
/// cannot, so a compromised issuer cannot put a machine of its own into a place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairBody {
    pub topology: TopologyId,
    pub slot: Slot,
    pub old_holder: [u8; 32],
    pub new_holder: [u8; 32],
    /// The revision number this repair is valid for.
    pub number: u64,
}

impl RepairBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(&self.topology.0);
        enc_slot(&mut e, &self.slot);
        e.raw(&self.old_holder).raw(&self.new_holder).u64(self.number);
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
        let topology = TopologyId(d.array::<32>()?);
        let slot = dec_slot(d)?;
        let old_holder = d.array::<32>()?;
        let new_holder = d.array::<32>()?;
        let number = d.u64()?;
        let signature = read_sig(d, "signature")?;
        Ok(SignedRepair { body: RepairBody { topology, slot, old_holder, new_holder, number }, signature })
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

/// What a reader remembers between revisions. Starts at the genesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainState {
    pub genesis: Genesis,
    pub epoch: u64,
    pub number: u64,
    pub head: [u8; 32],
    /// Holder of each place, as last admitted. A place is never forgotten: giving it to
    /// another key needs a repair record, also after the machine was removed.
    pub holders: BTreeMap<Slot, [u8; 32]>,
    pub revoked: BTreeSet<[u8; 32]>,
}

impl ChainState {
    pub fn new(genesis: Genesis) -> Self {
        ChainState { genesis, epoch: 0, number: 0, head: [0; 32], holders: BTreeMap::new(), revoked: BTreeSet::new() }
    }
    pub fn id(&self) -> TopologyId {
        self.genesis.id()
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
    PrevMismatch,
    FromFuture,
    AdmissionsHashMismatch,
    /// One place with two holder keys inside one revision.
    HolderConflict(Slot),
    /// A place changed its holder key and no repair record from the owner covers it.
    RebindWithoutRepair(Slot),
    /// A repair record that is not signed by the owner, is for another revision or does not match.
    RepairInvalid(Slot),
    /// A repair record that no change of this revision needs.
    RepairUnused(Slot),
    /// A key that was revoked is admitted again, or the revoked list lost an entry.
    RevocationDropped,
    HolderRevoked(Slot),
    TopologyHashMismatch,
    TopologyInvalid(String),
    /// An admission the signed topology does not grant: the revision gives more than the topology says.
    Widened(Box<Admission>),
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
            ChainError::PrevMismatch => f.write_str("revision does not follow the current head"),
            ChainError::FromFuture => f.write_str("revision is dated in the future"),
            ChainError::AdmissionsHashMismatch => f.write_str("admissions do not match the revision"),
            ChainError::HolderConflict(s) => write!(f, "place {}#{} has two holder keys", s.node, s.index),
            ChainError::RebindWithoutRepair(s) => write!(f, "place {}#{} got another holder key without a repair record of the owner", s.node, s.index),
            ChainError::RepairInvalid(s) => write!(f, "repair record for {}#{} is not valid", s.node, s.index),
            ChainError::RepairUnused(s) => write!(f, "repair record for {}#{} changes nothing", s.node, s.index),
            ChainError::RevocationDropped => f.write_str("a revoked key was dropped from the list"),
            ChainError::HolderRevoked(s) => write!(f, "place {}#{} is held by a revoked key", s.node, s.index),
            ChainError::TopologyHashMismatch => f.write_str("topology bytes do not match the revision"),
            ChainError::TopologyInvalid(m) => write!(f, "topology: {m}"),
            ChainError::Widened(a) => write!(f, "admission of {}#{} on connection {} is not in the signed topology", a.member.node, a.member.index, a.channel.connection),
        }
    }
}

impl std::error::Error for ChainError {}

/// Accept the next revision, or say why not. Returns the new state; the old one is untouched.
pub fn accept(state: &ChainState, b: &Bundle, now: u64) -> Result<ChainState, ChainError> {
    let rev = &b.revision.body;
    let id = state.id();

    // Who signed: the owner delegated this key as issuer.
    b.delegation.verify(&state.genesis, KeyRole::Issuer, now).map_err(ChainError::Delegation)?;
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
    if rev.number != state.number + 1 {
        return Err(ChainError::NumberNotNext { expected: state.number + 1, got: rev.number });
    }
    if rev.prev != state.head {
        return Err(ChainError::PrevMismatch);
    }
    if rev.issued_at > now.saturating_add(MAX_SKEW_SECS) {
        return Err(ChainError::FromFuture);
    }

    // What it admits.
    if rev.admissions_hash != admissions_hash(&b.admissions) {
        return Err(ChainError::AdmissionsHashMismatch);
    }
    let mut now_holders: BTreeMap<Slot, [u8; 32]> = BTreeMap::new();
    for r in &b.admissions {
        match now_holders.insert(r.admission.member.clone(), r.holder) {
            Some(prev) if prev != r.holder => return Err(ChainError::HolderConflict(r.admission.member.clone())),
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
            return Err(ChainError::HolderRevoked(slot.clone()));
        }
    }

    // A place that changes its key needs the owner, not the issuer.
    let mut used = BTreeSet::new();
    for (slot, h) in &now_holders {
        if let Some(old) = state.holders.get(slot) {
            if old != h {
                let repair = b.repairs.iter().find(|r| &r.body.slot == slot);
                let Some(r) = repair else { return Err(ChainError::RebindWithoutRepair(slot.clone())) };
                let ok = r.body.topology == id
                    && r.body.number == rev.number
                    && &r.body.old_holder == old
                    && &r.body.new_holder == h
                    && state.genesis.owner.verify(REPAIR_DOMAIN, &r.body.encode(), &r.signature).is_ok();
                if !ok {
                    return Err(ChainError::RepairInvalid(slot.clone()));
                }
                used.insert(slot.clone());
            }
        }
    }
    for r in &b.repairs {
        if !used.contains(&r.body.slot) {
            return Err(ChainError::RepairUnused(r.body.slot.clone()));
        }
    }

    let mut holders = state.holders.clone();
    holders.extend(now_holders);
    Ok(ChainState { genesis: state.genesis.clone(), epoch: rev.epoch, number: rev.number, head: b.revision.head_hash(), holders, revoked })
}

/// For a reader that holds the topology in clear (the editor, the keeper): the bytes are the
/// ones the revision commits to, the topology is valid, and the admissions grant nothing the
/// topology does not. Returns the topology.
pub fn check_content(rev: &RevisionBody, topology_bytes: &[u8], instances: &Instances, admissions: &[AdmissionRecord]) -> Result<Topology, ChainError> {
    if hash_bytes(topology_bytes) != rev.topology_hash {
        return Err(ChainError::TopologyHashMismatch);
    }
    let t = Topology::decode(topology_bytes).map_err(|e| ChainError::TopologyInvalid(e.to_string()))?;
    let plan = compile(&t, instances).map_err(|e| ChainError::TopologyInvalid(e.to_string()))?;
    let granted = plan.admissions();
    for r in admissions {
        if !granted.contains(&r.admission) {
            return Err(ChainError::Widened(Box::new(r.admission.clone())));
        }
    }
    Ok(t)
}
