//! The self-certifying channel id `ct-wrap-channel-v1` and the manifest that carries it.
//!
//! A ct-wrap channel id is not a random address. It is the SHA-256 of the channel's
//! **descriptor**: the operator's hybrid public key, the suite, the policy flags, and the
//! `expose` side's holder key, X25519 key and static ML-KEM key, the hash of the edge CA
//! list, and a salt. The user receives the id in the invite code, out of band. The
//! descriptor itself may come from anywhere -- the portal, the control plane -- because
//! `wrap` recomputes the id and refuses on any difference. Whoever controls the delivery path
//! of the descriptor can therefore not swap a key, switch the suite, or clear a policy flag:
//! each of those yields a different id, one the user's code does not name and no grant exists
//! for.
//!
//! What the id binds is fixed for the life of the channel. A new operator key, `expose` key,
//! ML-KEM key, policy or edge CA list is a new channel with new invitations. The manifest
//! adds the parts that may change -- edge addresses, service names, the control-plane URL --
//! under the operator's hybrid signature and a serial number that never goes backwards.
//!
//! The control plane accepts any 32-byte channel id, and the edge treats it as an opaque
//! address, so a hash-derived id needs no change there. Whether a given id is a ct-wrap
//! channel is local knowledge of the two ends (they hold the descriptor); it cannot be read
//! off the 32 bytes.

use sha2::{Digest, Sha256};

use super::e2e::SUITE_ID_E2E1;
use super::hybrid_sig::{HybridPublicKey, HybridSigError, HybridSignature, HybridSigningKey};
use super::mlkem::{MlKemPublicKey, MLKEM768_EK_LEN};
use super::wire::{base32_encode, put_var_bytes, Reader};
use crate::channel::ChannelId;
use crate::preimage::Preimage;

const CHANNEL_DOMAIN: &[u8] = b"ct-wrap-channel-v1";
const EDGE_CA_DOMAIN: &[u8] = b"ct-wrap-edge-ca-list-v1";
const MANIFEST_DOMAIN: &[u8] = b"ct-wrap-manifest-v2";
const MANIFEST_MAGIC: &[u8; 4] = b"CTM2";

/// Policy flags bound into the channel id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PolicyFlags(u32);

impl PolicyFlags {
    /// The end-to-end handshake must be the hybrid suite; there is no classical fallback.
    pub const PQ_REQUIRED: u32 = 1 << 0;
    /// Both ends run with grant revocation checks in `require` mode.
    pub const REVOCATION_REQUIRED: u32 = 1 << 1;
    /// The edge connection must present a certificate under the manifest's CA list.
    pub const EDGE_CA_PIN_REQUIRED: u32 = 1 << 2;
    /// The provider confirms the fingerprint of every new member (`expose --confirm`).
    pub const CONFIRM_MEMBERS: u32 = 1 << 3;

    const KNOWN: u32 =
        Self::PQ_REQUIRED | Self::REVOCATION_REQUIRED | Self::EDGE_CA_PIN_REQUIRED | Self::CONFIRM_MEMBERS;
    /// What the `legacy-forward` profile always sets.
    pub const LEGACY_FORWARD_REQUIRED: u32 =
        Self::PQ_REQUIRED | Self::REVOCATION_REQUIRED | Self::EDGE_CA_PIN_REQUIRED;

    /// The flags of the `legacy-forward` profile, optionally with member confirmation.
    pub fn legacy_forward(confirm_members: bool) -> Self {
        Self(Self::LEGACY_FORWARD_REQUIRED | if confirm_members { Self::CONFIRM_MEMBERS } else { 0 })
    }

    /// Wrap raw bits without checking them; [`WrapChannelDescriptor::validate`] does that.
    pub fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// The raw bits.
    pub fn bits(self) -> u32 {
        self.0
    }

    /// Whether `flag` is set.
    pub fn has(self, flag: u32) -> bool {
        self.0 & flag == flag
    }
}

/// Why a descriptor or manifest was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError {
    /// Wire bytes malformed.
    Malformed,
    /// The descriptor names a suite other than `ct-e2e/1`.
    UnsupportedSuite,
    /// A policy flag this build does not know is set. Unknown policy is refused, not ignored.
    UnknownPolicyFlag,
    /// A flag the `legacy-forward` profile requires is missing (for example `pq=required`).
    PolicyTooWeak,
    /// The descriptor does not hash to the channel id the user's invite code names.
    ChannelIdMismatch,
    /// The manifest's edge CA list is not the one bound into the channel id.
    EdgeCaMismatch,
    /// The profile requires an edge CA pin and the list is empty.
    EdgeCaMissing,
    /// The operator's hybrid signature over the manifest does not verify.
    BadSignature(HybridSigError),
    /// The manifest's serial is lower than one already accepted for this channel.
    Rollback,
    /// Same serial as the pinned manifest but different content.
    SerialReused,
    /// A field exceeds its limit or holds a character outside its alphabet.
    FieldInvalid(&'static str),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManifestError::Malformed => write!(f, "manifest bytes malformed"),
            ManifestError::UnsupportedSuite => write!(f, "channel descriptor names an unsupported suite"),
            ManifestError::UnknownPolicyFlag => write!(f, "channel descriptor sets an unknown policy flag"),
            ManifestError::PolicyTooWeak => write!(f, "channel descriptor lacks a policy the profile requires"),
            ManifestError::ChannelIdMismatch => {
                write!(f, "manifest does not belong to the channel id of the invite code")
            }
            ManifestError::EdgeCaMismatch => write!(f, "manifest edge CA list differs from the one in the channel id"),
            ManifestError::EdgeCaMissing => write!(f, "manifest carries no edge CA although the pin is required"),
            ManifestError::BadSignature(e) => write!(f, "manifest signature invalid: {e}"),
            ManifestError::Rollback => write!(f, "manifest serial is older than the pinned one"),
            ManifestError::SerialReused => write!(f, "manifest reuses a serial with different content"),
            ManifestError::FieldInvalid(which) => write!(f, "manifest field invalid: {which}"),
        }
    }
}

impl std::error::Error for ManifestError {}

/// SHA-256 over an edge CA list (DER certificates). Order-independent and duplicate-free: the
/// list is sorted and deduplicated before hashing, so the same set always gives one hash.
pub fn edge_ca_list_hash(cas: &[Vec<u8>]) -> [u8; 32] {
    let mut sorted: Vec<&[u8]> = cas.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut p = Preimage::new(EDGE_CA_DOMAIN).u32(sorted.len() as u32);
    for ca in sorted {
        p = p.var_bytes(ca);
    }
    Sha256::digest(p.finish()).into()
}

/// Everything a ct-wrap channel id commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapChannelDescriptor {
    /// The operator's hybrid public key: signs grants, invitations and the manifest.
    pub operator: HybridPublicKey,
    /// Handshake suite id; [`SUITE_ID_E2E1`].
    pub suite: u8,
    /// Policy flags.
    pub policy: PolicyFlags,
    /// The `expose` side's holder key (Ed25519).
    pub holder: [u8; 32],
    /// The `expose` side's Noise static key (X25519).
    pub noise: [u8; 32],
    /// The `expose` side's static ML-KEM-768 key.
    pub mlkem: MlKemPublicKey,
    /// [`edge_ca_list_hash`] of the edge CA list.
    pub edge_ca_hash: [u8; 32],
    /// Random salt: two channels with otherwise equal descriptors get different ids.
    pub salt: [u8; 32],
}

impl WrapChannelDescriptor {
    /// Wire length of [`WrapChannelDescriptor::encode`].
    pub const WIRE_LEN: usize = HybridPublicKey::WIRE_LEN + 1 + 4 + 32 + 32 + MLKEM768_EK_LEN + 32 + 32;

    /// `operator(1985) ‖ suite(1) ‖ policy(u32 LE) ‖ holder(32) ‖ noise(32) ‖ mlkem(1184) ‖
    /// edge_ca_hash(32) ‖ salt(32)`. All fields have fixed sizes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(&self.operator.encode());
        out.push(self.suite);
        out.extend_from_slice(&self.policy.bits().to_le_bytes());
        out.extend_from_slice(&self.holder);
        out.extend_from_slice(&self.noise);
        out.extend_from_slice(self.mlkem.as_bytes());
        out.extend_from_slice(&self.edge_ca_hash);
        out.extend_from_slice(&self.salt);
        out
    }

    /// Inverse of [`WrapChannelDescriptor::encode`]. Validates the keys, not the policy; call
    /// [`WrapChannelDescriptor::validate`] before trusting it.
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        if bytes.len() != Self::WIRE_LEN {
            return Err(ManifestError::Malformed);
        }
        let mut r = Reader::new(bytes);
        let operator = HybridPublicKey::decode(r.take(HybridPublicKey::WIRE_LEN).ok_or(ManifestError::Malformed)?)
            .map_err(|_| ManifestError::Malformed)?;
        let suite = r.u8().ok_or(ManifestError::Malformed)?;
        let policy = PolicyFlags::from_bits(r.u32_le().ok_or(ManifestError::Malformed)?);
        let holder = r.array::<32>().ok_or(ManifestError::Malformed)?;
        let noise = r.array::<32>().ok_or(ManifestError::Malformed)?;
        let mlkem = MlKemPublicKey::from_bytes(r.take(MLKEM768_EK_LEN).ok_or(ManifestError::Malformed)?)
            .map_err(|_| ManifestError::Malformed)?;
        let edge_ca_hash = r.array::<32>().ok_or(ManifestError::Malformed)?;
        let salt = r.array::<32>().ok_or(ManifestError::Malformed)?;
        if !r.finish() {
            return Err(ManifestError::Malformed);
        }
        Ok(Self { operator, suite, policy, holder, noise, mlkem, edge_ca_hash, salt })
    }

    /// The channel id: `SHA-256(len‖"ct-wrap-channel-v1" ‖ encode())`.
    pub fn channel_id(&self) -> ChannelId {
        ChannelId(Sha256::digest(Preimage::new(CHANNEL_DOMAIN).fixed(&self.encode()).finish()).into())
    }

    /// Check suite and policy against the `legacy-forward` profile. Fails closed: an unknown
    /// flag or a missing required one is an error.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.suite != SUITE_ID_E2E1 {
            return Err(ManifestError::UnsupportedSuite);
        }
        if self.policy.bits() & !PolicyFlags::KNOWN != 0 {
            return Err(ManifestError::UnknownPolicyFlag);
        }
        if !self.policy.has(PolicyFlags::LEGACY_FORWARD_REQUIRED) {
            return Err(ManifestError::PolicyTooWeak);
        }
        Ok(())
    }

    /// Validate and check that this descriptor hashes to `expected`, the id from the invite
    /// code. This is the anchor of the whole trust chain on the `wrap` side.
    pub fn verify_against(&self, expected: &ChannelId) -> Result<(), ManifestError> {
        self.validate()?;
        // Not secret, so a plain comparison is fine.
        if self.channel_id() != *expected {
            return Err(ManifestError::ChannelIdMismatch);
        }
        Ok(())
    }
}

/// A short fingerprint of a channel id for humans to compare: 20 base32 characters (100 bits)
/// in four groups.
pub fn short_fingerprint(channel: &ChannelId) -> String {
    let s = base32_encode(&channel.0[..13]);
    let s = &s[..20];
    format!("{}-{}-{}-{}", &s[0..5], &s[5..10], &s[10..15], &s[15..20])
}

/// Transport protocol of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceProto {
    /// TCP forward.
    Tcp,
    /// UDP forward.
    Udp,
}

/// One service a channel offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapService {
    /// Service name: 1 to 63 characters of `a-z`, `0-9`, `-`.
    pub name: String,
    /// Transport protocol.
    pub proto: ServiceProto,
    /// The port the user's side offers locally by default.
    pub port: u16,
}

/// The part of a manifest that may change over the life of a channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestBody {
    /// Monotonic serial; a `wrap` never accepts a lower one than it has pinned.
    pub serial: u64,
    /// When this manifest was signed (unix seconds). Informational.
    pub issued_at: u64,
    /// Control-plane URL.
    pub cp_url: String,
    /// Edge addresses (`host:port`).
    pub edges: Vec<String>,
    /// Edge CA certificates (DER). Must hash to the descriptor's `edge_ca_hash`.
    pub edge_cas: Vec<Vec<u8>>,
    /// Services.
    pub services: Vec<WrapService>,
}

/// Prefix of a manifest edge entry that names an edge's channel relay.
pub const EDGE_RELAY_SCHEME: &str = "relay://";

/// One entry of [`ManifestBody::edges`], by how a member reaches the provider through it.
///
/// | entry | meaning |
/// |---|---|
/// | `host:port` | the provider's own session listener: the member dials it and speaks `ct-e2e/1` on the connection's first stream |
/// | `relay://host:port` | the channel relay of an edge: the member presents a join v2 there, the edge pairs it with the provider's parked leg and splices one stream, and `ct-e2e/1` runs on that stream |
///
/// Either way the QUIC hop is dialled with the manifest's CA list as the only trust anchors.
/// An entry with another scheme is one this version does not know; a member skips it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeEntry<'a> {
    /// The provider's session listener at `host:port`.
    Direct(&'a str),
    /// An edge's channel relay at `host:port`.
    Relay(&'a str),
    /// An entry with a scheme this version does not know.
    Unknown(&'a str),
}

impl<'a> EdgeEntry<'a> {
    /// Classify one entry of [`ManifestBody::edges`].
    pub fn parse(entry: &'a str) -> Self {
        if let Some(addr) = entry.strip_prefix(EDGE_RELAY_SCHEME) {
            return if addr.is_empty() || addr.contains('/') { EdgeEntry::Unknown(entry) } else { EdgeEntry::Relay(addr) };
        }
        if entry.contains("://") {
            return EdgeEntry::Unknown(entry);
        }
        EdgeEntry::Direct(entry)
    }
}

const MAX_URL: usize = 512;
const MAX_EDGES: usize = 16;
const MAX_EDGE_LEN: usize = 255;
const MAX_CAS: usize = 8;
const MAX_CA_LEN: usize = 8192;
const MAX_SERVICES: usize = 64;
const MAX_SERVICE_NAME: usize = 63;
const MAX_BODY: usize = 128 * 1024;

fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SERVICE_NAME
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn printable(s: &str) -> bool {
    s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl ManifestBody {
    fn check(&self) -> Result<(), ManifestError> {
        if self.cp_url.len() > MAX_URL || !printable(&self.cp_url) {
            return Err(ManifestError::FieldInvalid("cp_url"));
        }
        if self.edges.len() > MAX_EDGES || self.edges.iter().any(|e| e.is_empty() || e.len() > MAX_EDGE_LEN || !printable(e))
        {
            return Err(ManifestError::FieldInvalid("edges"));
        }
        if self.edge_cas.len() > MAX_CAS || self.edge_cas.iter().any(|c| c.is_empty() || c.len() > MAX_CA_LEN) {
            return Err(ManifestError::FieldInvalid("edge_cas"));
        }
        if self.services.len() > MAX_SERVICES || self.services.iter().any(|s| !valid_service_name(&s.name)) {
            return Err(ManifestError::FieldInvalid("services"));
        }
        Ok(())
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.serial.to_le_bytes());
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        put_var_bytes(&mut out, self.cp_url.as_bytes());
        out.push(self.edges.len() as u8);
        for e in &self.edges {
            put_var_bytes(&mut out, e.as_bytes());
        }
        out.push(self.edge_cas.len() as u8);
        for c in &self.edge_cas {
            put_var_bytes(&mut out, c);
        }
        out.push(self.services.len() as u8);
        for s in &self.services {
            put_var_bytes(&mut out, s.name.as_bytes());
            out.push(match s.proto {
                ServiceProto::Tcp => 1,
                ServiceProto::Udp => 2,
            });
            out.extend_from_slice(&s.port.to_be_bytes());
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        fn string(r: &mut Reader<'_>, max: usize) -> Result<String, ManifestError> {
            let raw = r.var_bytes(max).ok_or(ManifestError::Malformed)?;
            String::from_utf8(raw.to_vec()).map_err(|_| ManifestError::Malformed)
        }
        let mut r = Reader::new(bytes);
        let serial = r.u64_le().ok_or(ManifestError::Malformed)?;
        let issued_at = r.u64_le().ok_or(ManifestError::Malformed)?;
        let cp_url = string(&mut r, MAX_URL)?;
        let n = r.u8().ok_or(ManifestError::Malformed)? as usize;
        let mut edges = Vec::with_capacity(n.min(MAX_EDGES));
        for _ in 0..n {
            edges.push(string(&mut r, MAX_EDGE_LEN)?);
        }
        let n = r.u8().ok_or(ManifestError::Malformed)? as usize;
        let mut edge_cas = Vec::with_capacity(n.min(MAX_CAS));
        for _ in 0..n {
            edge_cas.push(r.var_bytes(MAX_CA_LEN).ok_or(ManifestError::Malformed)?.to_vec());
        }
        let n = r.u8().ok_or(ManifestError::Malformed)? as usize;
        let mut services = Vec::with_capacity(n.min(MAX_SERVICES));
        for _ in 0..n {
            let name = string(&mut r, MAX_SERVICE_NAME)?;
            let proto = match r.u8().ok_or(ManifestError::Malformed)? {
                1 => ServiceProto::Tcp,
                2 => ServiceProto::Udp,
                _ => return Err(ManifestError::Malformed),
            };
            let port = r.u16_be().ok_or(ManifestError::Malformed)?;
            services.push(WrapService { name, proto, port });
        }
        if !r.finish() {
            return Err(ManifestError::Malformed);
        }
        let body = Self { serial, issued_at, cp_url, edges, edge_cas, services };
        body.check()?;
        Ok(body)
    }
}

/// A channel manifest: descriptor, mutable body, and the operator's hybrid signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapManifest {
    /// What the channel id commits to.
    pub descriptor: WrapChannelDescriptor,
    /// What may change under the operator's signature.
    pub body: ManifestBody,
    /// Operator signature over [`WrapManifest::signing_bytes`].
    pub signature: HybridSignature,
}

/// What a `wrap` remembers about a channel after the first accepted manifest (trust on first
/// use). The channel id already fixes the operator and the `expose` keys; the pin adds the
/// serial so an old manifest cannot be replayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestPin {
    /// The channel.
    pub channel: ChannelId,
    /// Serial of the last accepted manifest.
    pub serial: u64,
    /// SHA-256 of that manifest's encoding.
    pub digest: [u8; 32],
}

impl WrapManifest {
    fn signing_bytes(channel: &ChannelId, body: &ManifestBody) -> Vec<u8> {
        Preimage::new(MANIFEST_DOMAIN).fixed(&channel.0).var_bytes(&body.encode()).finish()
    }

    /// Sign a manifest. Fails if the body breaks a limit, if `operator` is not the
    /// descriptor's operator, or if the edge CA list does not match the descriptor.
    pub fn sign<R: rand::RngCore + rand::CryptoRng>(
        descriptor: WrapChannelDescriptor,
        body: ManifestBody,
        operator: &HybridSigningKey,
        rng: &mut R,
    ) -> Result<Self, ManifestError> {
        descriptor.validate()?;
        body.check()?;
        if operator.public() != &descriptor.operator {
            return Err(ManifestError::BadSignature(HybridSigError::BadKey));
        }
        if edge_ca_list_hash(&body.edge_cas) != descriptor.edge_ca_hash {
            return Err(ManifestError::EdgeCaMismatch);
        }
        let signature = operator
            .sign(MANIFEST_DOMAIN, &Self::signing_bytes(&descriptor.channel_id(), &body), rng)
            .map_err(ManifestError::BadSignature)?;
        Ok(Self { descriptor, body, signature })
    }

    /// `"CTM2" ‖ descriptor ‖ len(body) ‖ body ‖ signature`.
    pub fn encode(&self) -> Vec<u8> {
        let body = self.body.encode();
        let mut out =
            Vec::with_capacity(4 + WrapChannelDescriptor::WIRE_LEN + 4 + body.len() + HybridSignature::WIRE_LEN);
        out.extend_from_slice(MANIFEST_MAGIC);
        out.extend_from_slice(&self.descriptor.encode());
        put_var_bytes(&mut out, &body);
        out.extend_from_slice(&self.signature.encode());
        out
    }

    /// Inverse of [`WrapManifest::encode`]. Decoding proves nothing; call
    /// [`WrapManifest::verify`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        let mut r = Reader::new(bytes);
        if r.take(4) != Some(&MANIFEST_MAGIC[..]) {
            return Err(ManifestError::Malformed);
        }
        let descriptor =
            WrapChannelDescriptor::decode(r.take(WrapChannelDescriptor::WIRE_LEN).ok_or(ManifestError::Malformed)?)?;
        let body = ManifestBody::decode(r.var_bytes(MAX_BODY).ok_or(ManifestError::Malformed)?)?;
        let signature = HybridSignature::decode(r.take(HybridSignature::WIRE_LEN).ok_or(ManifestError::Malformed)?)
            .map_err(|_| ManifestError::Malformed)?;
        if !r.finish() {
            return Err(ManifestError::Malformed);
        }
        Ok(Self { descriptor, body, signature })
    }

    /// SHA-256 of the encoding.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// Verify a manifest received from an untrusted source against the channel id from the
    /// invite code and, if there is one, the pin from an earlier contact.
    ///
    /// Checks, in order: the descriptor is a valid `legacy-forward` descriptor and hashes to
    /// `expected`; the operator's hybrid signature covers the body; the edge CA list is the
    /// one bound into the id and is not empty; the serial does not go backwards. Returns the
    /// pin to store.
    pub fn verify(&self, expected: &ChannelId, pin: Option<&ManifestPin>) -> Result<ManifestPin, ManifestError> {
        self.descriptor.verify_against(expected)?;
        self.body.check()?;
        self.descriptor
            .operator
            .verify(MANIFEST_DOMAIN, &Self::signing_bytes(expected, &self.body), &self.signature)
            .map_err(ManifestError::BadSignature)?;
        if edge_ca_list_hash(&self.body.edge_cas) != self.descriptor.edge_ca_hash {
            return Err(ManifestError::EdgeCaMismatch);
        }
        if self.descriptor.policy.has(PolicyFlags::EDGE_CA_PIN_REQUIRED) && self.body.edge_cas.is_empty() {
            return Err(ManifestError::EdgeCaMissing);
        }
        let digest = self.digest();
        if let Some(pin) = pin {
            if pin.channel != *expected {
                return Err(ManifestError::ChannelIdMismatch);
            }
            if self.body.serial < pin.serial {
                return Err(ManifestError::Rollback);
            }
            if self.body.serial == pin.serial && digest != pin.digest {
                return Err(ManifestError::SerialReused);
            }
        }
        Ok(ManifestPin { channel: *expected, serial: self.body.serial, digest })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctwrap::mlkem::MlKemKeypair;
    use rand::SeedableRng;

    fn rng(n: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([n; 32])
    }

    fn operator() -> HybridSigningKey {
        HybridSigningKey::from_secret_bytes(&[0x51; 64])
    }

    fn cas() -> Vec<Vec<u8>> {
        vec![b"ca-one-der".to_vec(), b"ca-two-der".to_vec()]
    }

    fn descriptor() -> WrapChannelDescriptor {
        WrapChannelDescriptor {
            operator: operator().public().clone(),
            suite: SUITE_ID_E2E1,
            policy: PolicyFlags::legacy_forward(false),
            holder: [0x21; 32],
            noise: [0x22; 32],
            mlkem: MlKemKeypair::from_seed(&[0x23; 64]).public().clone(),
            edge_ca_hash: edge_ca_list_hash(&cas()),
            salt: [0x24; 32],
        }
    }

    fn body(serial: u64) -> ManifestBody {
        ManifestBody {
            serial,
            issued_at: 1_800_000_000,
            cp_url: "https://cp.example.test".into(),
            edges: vec!["edge.example.test:443".into()],
            edge_cas: cas(),
            services: vec![WrapService { name: "postgres".into(), proto: ServiceProto::Tcp, port: 5432 }],
        }
    }

    fn manifest(serial: u64) -> WrapManifest {
        WrapManifest::sign(descriptor(), body(serial), &operator(), &mut rng(1)).unwrap()
    }

    #[test]
    fn the_descriptor_round_trips_and_has_the_documented_length() {
        let d = descriptor();
        let bytes = d.encode();
        assert_eq!(bytes.len(), WrapChannelDescriptor::WIRE_LEN);
        assert_eq!(bytes.len(), 3302);
        assert_eq!(WrapChannelDescriptor::decode(&bytes).unwrap(), d);
        assert_eq!(WrapChannelDescriptor::decode(&bytes[..3301]), Err(ManifestError::Malformed));
    }

    /// Each field the id commits to changes the id. This is what makes the id an anchor.
    #[test]
    fn every_bound_field_changes_the_channel_id() {
        let base = descriptor();
        let id = base.channel_id();
        let mut variants: Vec<(&str, WrapChannelDescriptor)> = Vec::new();
        let mut d = base.clone();
        d.operator = HybridSigningKey::from_secret_bytes(&[0x52; 64]).public().clone();
        variants.push(("operator", d));
        let mut d = base.clone();
        d.suite = 2;
        variants.push(("suite", d));
        let mut d = base.clone();
        d.policy = PolicyFlags::legacy_forward(true);
        variants.push(("policy", d));
        let mut d = base.clone();
        d.policy = PolicyFlags::from_bits(base.policy.bits() & !PolicyFlags::PQ_REQUIRED);
        variants.push(("policy without pq", d));
        let mut d = base.clone();
        d.holder[0] ^= 1;
        variants.push(("holder", d));
        let mut d = base.clone();
        d.noise[0] ^= 1;
        variants.push(("noise", d));
        let mut d = base.clone();
        d.mlkem = MlKemKeypair::from_seed(&[0x99; 64]).public().clone();
        variants.push(("mlkem", d));
        let mut d = base.clone();
        d.edge_ca_hash[0] ^= 1;
        variants.push(("edge ca", d));
        let mut d = base.clone();
        d.salt[0] ^= 1;
        variants.push(("salt", d));
        for (what, d) in variants {
            assert_ne!(d.channel_id(), id, "changing {what} must change the channel id");
            assert!(d.verify_against(&id).is_err(), "a descriptor with a different {what} is refused");
        }
        assert_eq!(base.verify_against(&id), Ok(()));
    }

    #[test]
    fn the_channel_id_is_stable() {
        // Pinned so an accidental change of the derivation is caught: an id is printed in
        // invite codes and stored by users.
        assert_eq!(
            crate::hex::encode(&descriptor().channel_id().0),
            "58eb997f17811d6fda26625c4abf09ba3e162a18fcba8f1baa4a9180f5f137fa",
        );
    }

    #[test]
    fn validation_fails_closed_on_suite_and_policy() {
        let mut d = descriptor();
        d.suite = 0;
        assert_eq!(d.validate(), Err(ManifestError::UnsupportedSuite));
        let mut d = descriptor();
        d.policy = PolicyFlags::from_bits(d.policy.bits() | 1 << 20);
        assert_eq!(d.validate(), Err(ManifestError::UnknownPolicyFlag));
        for missing in
            [PolicyFlags::PQ_REQUIRED, PolicyFlags::REVOCATION_REQUIRED, PolicyFlags::EDGE_CA_PIN_REQUIRED]
        {
            let mut d = descriptor();
            d.policy = PolicyFlags::from_bits(d.policy.bits() & !missing);
            assert_eq!(d.validate(), Err(ManifestError::PolicyTooWeak));
        }
    }

    #[test]
    fn the_edge_ca_hash_ignores_order_and_duplicates_but_not_content() {
        let a = edge_ca_list_hash(&[b"x".to_vec(), b"y".to_vec()]);
        assert_eq!(a, edge_ca_list_hash(&[b"y".to_vec(), b"x".to_vec()]));
        assert_eq!(a, edge_ca_list_hash(&[b"y".to_vec(), b"x".to_vec(), b"y".to_vec()]));
        assert_ne!(a, edge_ca_list_hash(&[b"x".to_vec()]));
        assert_ne!(a, edge_ca_list_hash(&[b"xy".to_vec()]));
        assert_ne!(edge_ca_list_hash(&[]), edge_ca_list_hash(&[Vec::new()]));
    }

    #[test]
    fn a_manifest_round_trips_and_verifies() {
        let m = manifest(1);
        let id = m.descriptor.channel_id();
        let decoded = WrapManifest::decode(&m.encode()).unwrap();
        assert_eq!(decoded, m);
        let pin = decoded.verify(&id, None).unwrap();
        assert_eq!(pin.serial, 1);
        assert_eq!(pin.channel, id);
    }

    /// Gate G19: a manifest delivered by a hostile portal with another operator key, another
    /// edge CA or `pq` switched off is refused before anything is dialled.
    #[test]
    fn a_manifest_with_a_swapped_operator_ca_or_policy_is_refused() {
        let good = manifest(1);
        let id = good.descriptor.channel_id();

        // Another operator signs a complete, self-consistent manifest for the same services.
        let evil = HybridSigningKey::from_secret_bytes(&[0x66; 64]);
        let mut d = descriptor();
        d.operator = evil.public().clone();
        let forged = WrapManifest::sign(d, body(1), &evil, &mut rng(2)).unwrap();
        assert_eq!(forged.verify(&id, None), Err(ManifestError::ChannelIdMismatch));

        // Another edge CA list, self-consistent.
        let mut d = descriptor();
        let mut b = body(1);
        b.edge_cas = vec![b"attacker-ca".to_vec()];
        d.edge_ca_hash = edge_ca_list_hash(&b.edge_cas);
        let forged = WrapManifest::sign(d, b, &operator(), &mut rng(3)).unwrap();
        assert_eq!(forged.verify(&id, None), Err(ManifestError::ChannelIdMismatch));

        // The genuine descriptor with a swapped CA list in the body.
        let mut tampered = good.clone();
        tampered.body.edge_cas = vec![b"attacker-ca".to_vec()];
        assert!(matches!(tampered.verify(&id, None), Err(ManifestError::BadSignature(_))));

        // pq switched off in the descriptor.
        let mut tampered = good.clone();
        tampered.descriptor.policy =
            PolicyFlags::from_bits(tampered.descriptor.policy.bits() & !PolicyFlags::PQ_REQUIRED);
        assert_eq!(tampered.verify(&id, None), Err(ManifestError::PolicyTooWeak));

        // A changed service list without the operator key.
        let mut tampered = good.clone();
        tampered.body.services[0].port = 1;
        assert!(matches!(tampered.verify(&id, None), Err(ManifestError::BadSignature(_))));

        assert!(good.verify(&id, None).is_ok());
    }

    #[test]
    fn the_serial_never_goes_backwards_and_is_not_reused() {
        let id = descriptor().channel_id();
        let m5 = manifest(5);
        let pin = m5.verify(&id, None).unwrap();
        assert_eq!(manifest(4).verify(&id, Some(&pin)), Err(ManifestError::Rollback));
        assert_eq!(m5.verify(&id, Some(&pin)), Ok(pin), "the same manifest again is fine");
        let mut other = body(5);
        other.edges = vec!["other.example.test:443".into()];
        let same_serial = WrapManifest::sign(descriptor(), other, &operator(), &mut rng(4)).unwrap();
        assert_eq!(same_serial.verify(&id, Some(&pin)), Err(ManifestError::SerialReused));
        let pin6 = manifest(6).verify(&id, Some(&pin)).unwrap();
        assert_eq!(pin6.serial, 6);
        let foreign = ManifestPin { channel: ChannelId([9; 32]), ..pin };
        assert_eq!(manifest(6).verify(&id, Some(&foreign)), Err(ManifestError::ChannelIdMismatch));
    }

    #[test]
    fn signing_refuses_an_inconsistent_manifest() {
        let mut b = body(1);
        b.edge_cas.push(b"extra".to_vec());
        assert_eq!(
            WrapManifest::sign(descriptor(), b, &operator(), &mut rng(5)).unwrap_err(),
            ManifestError::EdgeCaMismatch
        );
        let other = HybridSigningKey::from_secret_bytes(&[0x77; 64]);
        assert!(matches!(
            WrapManifest::sign(descriptor(), body(1), &other, &mut rng(5)).unwrap_err(),
            ManifestError::BadSignature(_)
        ));
        let mut b = body(1);
        b.services[0].name = "Bad Name".into();
        assert_eq!(
            WrapManifest::sign(descriptor(), b, &operator(), &mut rng(5)).unwrap_err(),
            ManifestError::FieldInvalid("services")
        );
    }

    #[test]
    fn an_empty_ca_list_is_refused_when_the_pin_is_required() {
        let mut d = descriptor();
        d.edge_ca_hash = edge_ca_list_hash(&[]);
        let mut b = body(1);
        b.edge_cas.clear();
        let m = WrapManifest::sign(d.clone(), b, &operator(), &mut rng(6)).unwrap();
        assert_eq!(m.verify(&d.channel_id(), None), Err(ManifestError::EdgeCaMissing));
    }

    #[test]
    fn decoding_rejects_truncation_trailing_bytes_and_a_wrong_magic() {
        let bytes = manifest(1).encode();
        for cut in [0, 3, 4, 100, bytes.len() - 1] {
            assert!(WrapManifest::decode(&bytes[..cut]).is_err(), "truncated at {cut}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(WrapManifest::decode(&longer), Err(ManifestError::Malformed));
        let mut magic = bytes.clone();
        magic[3] = b'1';
        assert_eq!(WrapManifest::decode(&magic), Err(ManifestError::Malformed));
    }

    #[test]
    fn the_short_fingerprint_is_four_groups_of_five() {
        let fp = short_fingerprint(&ChannelId([0xAB; 32]));
        assert_eq!(fp.len(), 23);
        assert_eq!(fp.split('-').count(), 4);
        assert!(fp.split('-').all(|g| g.len() == 5));
        assert_ne!(fp, short_fingerprint(&ChannelId([0xAC; 32])));
    }
    #[test]
    fn edge_entries_are_direct_unless_they_carry_the_relay_scheme() {
        assert_eq!(EdgeEntry::parse("provider.example:4433"), EdgeEntry::Direct("provider.example:4433"));
        assert_eq!(EdgeEntry::parse("[2001:db8::1]:4433"), EdgeEntry::Direct("[2001:db8::1]:4433"));
        // A host that happens to be called "relay" is a host.
        assert_eq!(EdgeEntry::parse("relay:4436"), EdgeEntry::Direct("relay:4436"));
        assert_eq!(EdgeEntry::parse("relay://edge.example:4436"), EdgeEntry::Relay("edge.example:4436"));
        assert_eq!(EdgeEntry::parse("relay://[2001:db8::1]:4436"), EdgeEntry::Relay("[2001:db8::1]:4436"));
        // Nothing this version does not know is dialled as if it were a session listener.
        for unknown in ["relay://", "relay://edge.example:4436/x", "wss://edge.example/ws", "https://x"] {
            assert_eq!(EdgeEntry::parse(unknown), EdgeEntry::Unknown(unknown), "{unknown}");
        }
    }
}
