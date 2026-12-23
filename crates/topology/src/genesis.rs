//! Who owns a topology, and whom the owner lets act for it.
//!
//! The topology id is the hash of its [`Genesis`], which names the owner's hybrid key (Ed25519
//! and ML-DSA-65, both must verify). Whoever holds the id can check everything else by
//! themselves: nothing about the owner comes from the provider.

use crate::codec::{Dec, DecodeError, Enc, Meta, NEWER_VERSION};
use ct_common::ctwrap::hybrid_sig::{HybridPublicKey, HybridSignature, HybridSigningKey};
use sha2::{Digest, Sha256};

const GENESIS_MAGIC: &[u8; 3] = b"CTG";
const ID_DOMAIN: &[u8] = b"ct-topology/2 id";
pub(crate) const DELEGATION_DOMAIN: &[u8] = b"ct-topology/2 delegation";

/// The id of a topology: SHA-256 over the genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TopologyId(pub [u8; 32]);

pub(crate) fn sha(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((domain.len() as u32).to_le_bytes());
    h.update(domain);
    for p in parts {
        h.update((p.len() as u32).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// The founding statement. Not signed: it is hashed, and the hash is the id.
///
/// `threshold` and `recovery` are reserved now because the id commits to them, and an id cannot
/// be changed later. This build knows one owner key and no recovery path: a threshold other than
/// 1 would mean the owner wants more than one signature, which this build would silently not
/// ask for, so it refuses such a genesis ("newer version needed"). The same holds for a
/// recovery key: it would add a way to act that this build does not define, so a genesis that
/// names one is refused until a version defines it. Both fields are in the encoding now so
/// that ids made later can use them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Genesis {
    pub meta: Meta,
    pub owner: HybridPublicKey,
    /// How many owner signatures are needed. Always 1 in this version.
    pub threshold: u8,
    /// Reserved: a key that may replace the owner key. Must be `None`: this version refuses a genesis that names one.
    pub recovery: Option<HybridPublicKey>,
    /// Random, chosen by the owner; two topologies of one owner differ by it.
    pub nonce: [u8; 32],
}

impl Genesis {
    pub fn new(owner: HybridPublicKey, nonce: [u8; 32]) -> Self {
        Genesis { meta: Meta::default(), owner, threshold: 1, recovery: None, nonce }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(GENESIS_MAGIC);
        self.meta.put_head(&mut e);
        e.raw(&self.owner.encode()).u8(self.threshold);
        match &self.recovery {
            None => e.u8(0),
            Some(k) => e.u8(1).raw(&k.encode()),
        };
        e.raw(&self.nonce);
        self.meta.put_tail(&mut e);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        if &d.array::<3>()? != GENESIS_MAGIC {
            return Err(d.err("not a genesis (bad magic)"));
        }
        let head = Meta::read_head(&mut d)?;
        let owner = read_key(&mut d, "owner")?;
        let threshold = d.u8()?;
        if threshold != 1 {
            return Err(d.err_at("threshold", NEWER_VERSION));
        }
        // A recovery key would add a way to act that this version does not define: refused until it is.
        let recovery = if d.flag()? { return Err(d.err_at("recovery", NEWER_VERSION)) } else { None };
        let nonce = d.array::<32>()?;
        let meta = Meta::read_tail(&mut d, head)?;
        d.finish()?;
        Ok(Genesis { meta, owner, threshold, recovery, nonce })
    }

    pub fn id(&self) -> TopologyId {
        TopologyId(sha(ID_DOMAIN, &[&self.encode()]))
    }
}

pub(crate) fn read_key(d: &mut Dec, what: &str) -> Result<HybridPublicKey, DecodeError> {
    let b = d.exact(HybridPublicKey::WIRE_LEN)?;
    HybridPublicKey::decode(b).map_err(|_| d.err_at(what, "not a valid hybrid public key"))
}

pub(crate) fn read_sig(d: &mut Dec, what: &str) -> Result<HybridSignature, DecodeError> {
    let b = d.exact(HybridSignature::WIRE_LEN)?;
    HybridSignature::decode(b).map_err(|_| d.err_at(what, "not a valid hybrid signature"))
}

/// What a delegated key may sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRole {
    /// Revisions and revocations.
    Issuer,
    /// Freshness proofs only.
    Lease,
}

impl KeyRole {
    fn byte(self) -> u8 {
        match self {
            KeyRole::Issuer => 1,
            KeyRole::Lease => 2,
        }
    }
}

/// The owner lets `key` act in `role` until `not_after`. The epoch only ever goes up, and only
/// the owner's key raises it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub meta: Meta,
    pub topology: TopologyId,
    pub role: KeyRole,
    pub key: HybridPublicKey,
    pub epoch: u64,
    pub not_after: u64,
}

impl Delegation {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        self.meta.put_head(&mut e);
        e.raw(&self.topology.0).u8(self.role.byte()).raw(&self.key.encode()).u64(self.epoch).u64(self.not_after);
        self.meta.put_tail(&mut e);
        e.finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDelegation {
    pub body: Delegation,
    pub signature: HybridSignature,
}

impl SignedDelegation {
    /// Sign with the owner's key. `rnd` is the randomness of ML-DSA (the caller supplies it).
    pub fn sign(owner: &HybridSigningKey, body: Delegation, rnd: [u8; 32]) -> Self {
        let signature = owner.sign_with_randomness(DELEGATION_DOMAIN, &body.encode(), rnd).expect("signing");
        SignedDelegation { body, signature }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(&self.body.encode()).raw(&self.signature.encode());
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let head = Meta::read_head(&mut d)?;
        let topology = TopologyId(d.array::<32>()?);
        let role = match d.u8()? {
            1 => KeyRole::Issuer,
            2 => KeyRole::Lease,
            _ => return Err(d.err("unknown delegation role")),
        };
        let key = read_key(&mut d, "key")?;
        let epoch = d.u64()?;
        let not_after = d.u64()?;
        let meta = Meta::read_tail(&mut d, head)?;
        let signature = read_sig(&mut d, "signature")?;
        d.finish()?;
        Ok(SignedDelegation { body: Delegation { meta, topology, role, key, epoch, not_after }, signature })
    }

    /// The owner signed it, for this topology, in this role, and it has not run out at `at`.
    /// `at` is the time the signed thing claims for itself (a revision's `issued_at`) when a
    /// reader replays history, and the current time when it asks about a live proof.
    pub fn verify(&self, genesis: &Genesis, role: KeyRole, at: u64) -> Result<(), DelegationError> {
        if self.body.topology != genesis.id() {
            return Err(DelegationError::OtherTopology);
        }
        if self.body.role != role {
            return Err(DelegationError::WrongRole);
        }
        if genesis.owner.verify(DELEGATION_DOMAIN, &self.body.encode(), &self.signature).is_err() {
            return Err(DelegationError::NotSignedByOwner);
        }
        if at > self.body.not_after {
            return Err(DelegationError::Expired);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelegationError {
    OtherTopology,
    WrongRole,
    NotSignedByOwner,
    Expired,
}

impl std::fmt::Display for DelegationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DelegationError::OtherTopology => "delegation is for another topology",
            DelegationError::WrongRole => "delegation is for another role",
            DelegationError::NotSignedByOwner => "delegation is not signed by the owner's key",
            DelegationError::Expired => "delegation has run out",
        })
    }
}
