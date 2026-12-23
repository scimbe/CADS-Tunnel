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
use crate::compile::{compile, ChannelKey, Instances, Plan, Role, Slot};
use crate::genesis::{read_sig, sha, DelegationError, Genesis, KeyRole, SignedDelegation, TopologyId};
use crate::model::{Name, Topology};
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

/// An opaque 32-byte name of a channel or of a place. The provider reads admissions and must
/// not learn names of connections, nodes or services from them, so it only ever sees these.
pub type Ref = [u8; 32];

const REF_INNER: &[u8] = b"ct-topology/2 ref";
const REF_OUTER: &[u8] = b"ct-topology/2 ref key";

fn keyed(secret: &[u8; 32], kind: u8, topology: &TopologyId, parts: &[&[u8]]) -> Ref {
    let mut all: Vec<&[u8]> = vec![&topology.0];
    let k = [kind];
    all.push(&k);
    all.extend_from_slice(parts);
    let inner = sha(REF_INNER, &all);
    // Secret first, then a fixed-size inner hash: no extension of the outer hash is meaningful.
    sha(REF_OUTER, &[secret, &inner])
}

fn slot_bytes(s: &Slot) -> Vec<u8> {
    let mut e = Enc::new();
    e.str(s.node.as_str()).u16(s.index);
    e.finish()
}

/// The opaque name of a place (a machine in the role of a node). `secret` is the naming secret
/// of the topology: the owner and the machines have it, the provider does not.
pub fn slot_ref(topology: &TopologyId, secret: &[u8; 32], s: &Slot) -> Ref {
    keyed(secret, 1, topology, &[&slot_bytes(s)])
}

/// The opaque name of a channel.
pub fn channel_ref(topology: &TopologyId, secret: &[u8; 32], k: &ChannelKey) -> Ref {
    let init = k.initiator.as_ref().map(slot_bytes).unwrap_or_default();
    keyed(secret, 2, topology, &[k.connection.as_str().as_bytes(), &slot_bytes(&k.acceptor), &[k.initiator.is_some() as u8], &init])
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
        e.raw(&self.topology.0).raw(&self.slot);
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
        let slot = d.array::<32>()?;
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
    pub holders: BTreeMap<Ref, [u8; 32]>,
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
    HolderConflict(Ref),
    /// A place changed its holder key and no repair record from the owner covers it.
    RebindWithoutRepair(Ref),
    /// A repair record that is not signed by the owner, is for another revision or does not match.
    RepairInvalid(Ref),
    /// A repair record that no change of this revision needs.
    RepairUnused(Ref),
    /// A key that was revoked is admitted again, or the revoked list lost an entry.
    RevocationDropped,
    HolderRevoked(Ref),
    TopologyHashMismatch,
    TopologyInvalid(String),
    /// An admission the signed topology does not grant: the revision gives more than the topology says.
    /// A line of the admission list that the signed topology does not grant. `connection` is
    /// set when the channel is one of the topology's (the line then has a wrong member or role).
    Widened { connection: Option<Name>, member: Ref, role: Role },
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
            ChainError::HolderConflict(s) => write!(f, "place {} has two holder keys", short(s)),
            ChainError::RebindWithoutRepair(s) => write!(f, "place {} got another holder key without a repair record of the owner", short(s)),
            ChainError::RepairInvalid(s) => write!(f, "repair record for place {} is not valid", short(s)),
            ChainError::RepairUnused(s) => write!(f, "repair record for place {} changes nothing", short(s)),
            ChainError::RevocationDropped => f.write_str("a revoked key was dropped from the list"),
            ChainError::HolderRevoked(s) => write!(f, "place {} is held by a revoked key", short(s)),
            ChainError::TopologyHashMismatch => f.write_str("topology bytes do not match the revision"),
            ChainError::TopologyInvalid(m) => write!(f, "topology: {m}"),
            ChainError::Widened { connection, member, role } => match connection {
                Some(c) => write!(f, "admission of place {} as {role:?} on connection {c} is not in the signed topology", short(member)),
                None => write!(f, "admission of place {} as {role:?} on a channel the signed topology does not have", short(member)),
            },
        }
    }
}

impl std::error::Error for ChainError {}

/// First bytes of an opaque name, for messages.
pub fn short(r: &Ref) -> String {
    r[..6].iter().map(|b| format!("{b:02x}")).collect()
}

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

    // A place that changes its key needs the owner, not the issuer.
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
    Ok(ChainState { genesis: state.genesis.clone(), epoch: rev.epoch, number: rev.number, head: b.revision.head_hash(), holders, revoked })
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
