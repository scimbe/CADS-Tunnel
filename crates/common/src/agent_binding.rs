//! Signed agent-binding v1 (trace: AUF-20261011-079, AUF-20261011-049;
//! INC-20261011-305, INC-20261011-004).
//!
//! Binds a join/routing token to a specific tunnel AND to the agent's public key.
//! `crate::credential::Credential` binds only a `(tenant, agent)` pair — it carries
//! no token hash and no agent key, so a party that intercepts a join token can redeem
//! it under a key of its own choosing; the existing proof-of-possession only proves
//! possession of *some* key, not that it is the key the token was meant for
//! (INC-20261011-305). This module is a distinct type rather than a reshaping of
//! `Credential`, because `Credential::signing_bytes` is sealed to the `ct-cred:v1`
//! domain and changing its field set would move that preimage out from under every
//! already-signed credential.
//!
//! Domain-separated from `ct-cred:v1`: a binding signs under `ct-agent-binding:v1`
//! and a registration challenge under `ct-agent-reg:v1` (v2 below), so neither a
//! `Credential` signature nor a signature over one domain can ever verify as the other.
//!
//! **Registration challenge v2 (channel-bound).** The v1 challenge covers only the
//! verifier's nonce and the token. A hostile or compromised edge that an agent
//! connects to can therefore relay the nonce it received from a *real* edge to the
//! agent and use the answer there: it holds the token and the binding (both are in
//! the agent's request) and gets a valid proof as a signing oracle. v2 adds a value
//! both ends of ONE QUIC connection derive from its TLS session (RFC 5705 / 8446
//! exporter, [`CHANNEL_BINDING_LABEL`]): a proof made on the connection to the hostile
//! edge does not verify on the connection from the hostile edge to the real one. The
//! edge's `'V'` role speaks v2 only (no agent in the field spoke `'V'` before); the v1
//! functions stay for the golden vectors.

use crate::credential::UnixSeconds;
use crate::preimage::Preimage;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Clock skew tolerance for `issued_at` (N11): a binding "issued" up to this many
/// seconds in the verifier's future is still accepted, to absorb drift between the
/// issuer's and the verifier's clocks. Anything further ahead is rejected outright.
pub const CLOCK_SKEW_SECS: u64 = 300;

/// Maximum encoded size of a [`SignedAgentBinding`] (N10): generous for the payload's
/// fixed shape (a signature, two 32-byte fields, two `u64`s, and a bounded
/// `tunnel_id`) while bounding [`SignedAgentBinding::decode`]'s allocation against a
/// hostile peer.
const MAX_ENCODED_LEN: usize = 512;

/// Maximum byte length of [`AgentBinding::tunnel_id`].
const MAX_TUNNEL_ID_LEN: usize = 128;

/// Why binding verification, registration verification, or decode failed.
#[derive(Debug, PartialEq, Eq)]
pub enum AgentBindingError {
    /// The wire bytes were not a well-formed binding, or exceeded the size bound.
    Malformed,
    /// `tunnel_id` exceeds [`MAX_TUNNEL_ID_LEN`].
    TunnelIdTooLong,
    /// The presented token does not hash to the binding's `token_hash`.
    TokenMismatch,
    /// `now >= expires_at`.
    Expired,
    /// `issued_at` is further in the future than [`CLOCK_SKEW_SECS`] allows.
    IssuedInFuture,
    /// No issuer in the supplied list produced a valid `verify_strict` signature.
    UnknownIssuer,
    /// The agent's own signature over the registration challenge did not verify.
    BadSignature,
    /// The agent public key in the binding is not a valid ed25519 point.
    BadKey,
}

impl std::fmt::Display for AgentBindingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentBindingError::Malformed => write!(f, "agent binding bytes malformed"),
            AgentBindingError::TunnelIdTooLong => write!(f, "tunnel_id too long"),
            AgentBindingError::TokenMismatch => write!(f, "token does not match binding"),
            AgentBindingError::Expired => write!(f, "agent binding expired"),
            AgentBindingError::IssuedInFuture => {
                write!(f, "agent binding issued too far in the future")
            }
            AgentBindingError::UnknownIssuer => {
                write!(f, "agent binding signature matches no known issuer")
            }
            AgentBindingError::BadSignature => {
                write!(f, "registration challenge signature invalid")
            }
            AgentBindingError::BadKey => write!(f, "agent public key invalid"),
        }
    }
}

impl std::error::Error for AgentBindingError {}

/// The claims of an agent binding: this agent key, for this token, on this tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentBinding {
    pub tunnel_id: String,
    pub token_hash: [u8; 32],
    pub agent_pubkey: [u8; 32],
    pub issued_at: UnixSeconds,
    pub expires_at: UnixSeconds,
}

impl AgentBinding {
    /// Canonical, domain-separated bytes covered by the issuer signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        Preimage::new(b"ct-agent-binding:v1")
            .var_bytes(self.tunnel_id.as_bytes())
            .fixed(&self.token_hash)
            .fixed(&self.agent_pubkey)
            .u64(self.issued_at)
            .u64(self.expires_at)
            .finish()
    }

    /// `sha256(agent_pubkey)`, a stable short identifier for the bound key.
    pub fn key_fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.agent_pubkey).into()
    }
}

/// An [`AgentBinding`] together with an issuer's signature over its claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAgentBinding {
    pub binding: AgentBinding,
    pub signature: [u8; 64],
}

impl SignedAgentBinding {
    /// Sign `binding` with `signing_key`, producing the wire-ready pair.
    pub fn mint(signing_key: &SigningKey, binding: AgentBinding) -> Self {
        let signature = signing_key.sign(&binding.signing_bytes()).to_bytes();
        Self { binding, signature }
    }

    /// Encode to a self-describing binary wire form:
    /// `signature(64) | tunnel_id_len(u32 LE) | tunnel_id | token_hash(32) | agent_pubkey(32) | issued_at(u64 LE) | expires_at(u64 LE)`.
    pub fn encode(&self) -> Vec<u8> {
        let tunnel_id = self.binding.tunnel_id.as_bytes();
        let mut out = Vec::with_capacity(64 + 4 + tunnel_id.len() + 32 + 32 + 8 + 8);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&(tunnel_id.len() as u32).to_le_bytes());
        out.extend_from_slice(tunnel_id);
        out.extend_from_slice(&self.binding.token_hash);
        out.extend_from_slice(&self.binding.agent_pubkey);
        out.extend_from_slice(&self.binding.issued_at.to_le_bytes());
        out.extend_from_slice(&self.binding.expires_at.to_le_bytes());
        out
    }

    /// Decode from [`SignedAgentBinding::encode`]'s wire form. Rejects input over
    /// [`MAX_ENCODED_LEN`] and a `tunnel_id` over [`MAX_TUNNEL_ID_LEN`] before
    /// attempting to read it, so a hostile length prefix cannot drive an oversized
    /// allocation or read past the buffer.
    pub fn decode(bytes: &[u8]) -> Result<Self, AgentBindingError> {
        if bytes.len() > MAX_ENCODED_LEN {
            return Err(AgentBindingError::Malformed);
        }

        fn take<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8], AgentBindingError> {
            if cur.len() < n {
                return Err(AgentBindingError::Malformed);
            }
            let (head, tail) = cur.split_at(n);
            *cur = tail;
            Ok(head)
        }

        let mut cur = bytes;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(take(&mut cur, 64)?);

        let tunnel_id_len = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
        if tunnel_id_len > MAX_TUNNEL_ID_LEN {
            return Err(AgentBindingError::TunnelIdTooLong);
        }
        let tunnel_id = String::from_utf8(take(&mut cur, tunnel_id_len)?.to_vec())
            .map_err(|_| AgentBindingError::Malformed)?;

        let mut token_hash = [0u8; 32];
        token_hash.copy_from_slice(take(&mut cur, 32)?);
        let mut agent_pubkey = [0u8; 32];
        agent_pubkey.copy_from_slice(take(&mut cur, 32)?);

        let issued_at = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        let expires_at = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());

        if !cur.is_empty() {
            return Err(AgentBindingError::Malformed);
        }

        Ok(SignedAgentBinding {
            binding: AgentBinding {
                tunnel_id,
                token_hash,
                agent_pubkey,
                issued_at,
                expires_at,
            },
            signature,
        })
    }
}

/// Verify a signed binding against one of `issuers` at time `now`: that `token`
/// hashes to the bound `token_hash`, that it is neither expired nor implausibly
/// far in the future, and that it carries a strict ed25519 signature from one of
/// `issuers`. Cheap checks run first (N17) so a malformed or mismatched binding
/// never reaches signature verification. Stateless: no database, no network, no
/// lock, no replay cache.
pub fn verify_binding(
    issuers: &[[u8; 32]],
    signed: &SignedAgentBinding,
    token: &[u8],
    now: UnixSeconds,
) -> Result<(), AgentBindingError> {
    let binding = &signed.binding;

    if binding.tunnel_id.len() > MAX_TUNNEL_ID_LEN {
        return Err(AgentBindingError::TunnelIdTooLong);
    }

    let presented_hash: [u8; 32] = Sha256::digest(token).into();
    if !crate::ct::eq(&binding.token_hash, &presented_hash) {
        return Err(AgentBindingError::TokenMismatch);
    }

    if now >= binding.expires_at {
        return Err(AgentBindingError::Expired);
    }

    if binding.issued_at > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(AgentBindingError::IssuedInFuture);
    }

    let sig = Signature::from_bytes(&signed.signature);
    let message = binding.signing_bytes();
    for issuer in issuers {
        if let Ok(vk) = VerifyingKey::from_bytes(issuer) {
            if vk.verify_strict(&message, &sig).is_ok() {
                return Ok(());
            }
        }
    }
    Err(AgentBindingError::UnknownIssuer)
}

/// Canonical, domain-separated bytes for a registration challenge: binds the
/// verifier's `nonce` to the specific `token` being redeemed, under its own
/// `ct-agent-reg:v1` domain (never shared with [`AgentBinding::signing_bytes`]).
pub fn registration_challenge_bytes(nonce: &[u8; 32], token: &[u8]) -> Vec<u8> {
    Preimage::new(b"ct-agent-reg:v1")
        .fixed(nonce)
        .var_bytes(token)
        .finish()
}

/// TLS exporter label of the channel binding of a v2 registration challenge.
pub const CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-ct-agent-reg:v2";

/// Length of the exported channel binding.
pub const CHANNEL_BINDING_LEN: usize = 32;

/// Canonical bytes of a v2 registration challenge: [`registration_challenge_bytes`]
/// plus the `channel_binding` of the connection it is answered on, under the
/// `ct-agent-reg:v2` domain (a v1 signature never verifies as v2, nor the reverse).
pub fn registration_challenge_bytes_v2(
    nonce: &[u8; 32],
    token: &[u8],
    channel_binding: &[u8; CHANNEL_BINDING_LEN],
) -> Vec<u8> {
    Preimage::new(b"ct-agent-reg:v2")
        .fixed(nonce)
        .var_bytes(token)
        .fixed(channel_binding)
        .finish()
}

/// Sign a v2 registration challenge as the agent side of the exchange.
pub fn sign_registration_v2(
    agent_signing_key: &SigningKey,
    nonce: &[u8; 32],
    token: &[u8],
    channel_binding: &[u8; CHANNEL_BINDING_LEN],
) -> [u8; 64] {
    agent_signing_key
        .sign(&registration_challenge_bytes_v2(nonce, token, channel_binding))
        .to_bytes()
}

/// [`verify_registration`] for the v2 challenge: the binding checks are the same,
/// the possession signature must cover `channel_binding` of THIS connection.
pub fn verify_registration_v2(
    issuers: &[[u8; 32]],
    signed: &SignedAgentBinding,
    token: &[u8],
    nonce: &[u8; 32],
    channel_binding: &[u8; CHANNEL_BINDING_LEN],
    signature: &[u8; 64],
    now: UnixSeconds,
) -> Result<(), AgentBindingError> {
    verify_binding(issuers, signed, token, now)?;

    let vk = VerifyingKey::from_bytes(&signed.binding.agent_pubkey)
        .map_err(|_| AgentBindingError::BadKey)?;
    let sig = Signature::from_bytes(signature);
    let challenge = registration_challenge_bytes_v2(nonce, token, channel_binding);
    vk.verify_strict(&challenge, &sig)
        .map_err(|_| AgentBindingError::BadSignature)
}

/// Sign a registration challenge as the agent side of the exchange.
pub fn sign_registration(
    agent_signing_key: &SigningKey,
    nonce: &[u8; 32],
    token: &[u8],
) -> [u8; 64] {
    agent_signing_key
        .sign(&registration_challenge_bytes(nonce, token))
        .to_bytes()
}

/// Verify both sides of registration: the binding itself ([`verify_binding`]), and
/// that `signature` over `(nonce, token)` verifies **strictly** under the binding's
/// own `agent_pubkey` — proof that the peer presenting the binding holds the
/// private key the binding names, not merely some key of its own choosing.
pub fn verify_registration(
    issuers: &[[u8; 32]],
    signed: &SignedAgentBinding,
    token: &[u8],
    nonce: &[u8; 32],
    signature: &[u8; 64],
    now: UnixSeconds,
) -> Result<(), AgentBindingError> {
    verify_binding(issuers, signed, token, now)?;

    let vk = VerifyingKey::from_bytes(&signed.binding.agent_pubkey)
        .map_err(|_| AgentBindingError::BadKey)?;
    let sig = Signature::from_bytes(signature);
    let challenge = registration_challenge_bytes(nonce, token);
    vk.verify_strict(&challenge, &sig)
        .map_err(|_| AgentBindingError::BadSignature)
}

// ---------------------------------------------------------------------------------------------
// Enrolment: how an agent gets a binding from the control plane (scimbe/ct-agent#524)
// ---------------------------------------------------------------------------------------------
//
// The caller proves two things in one request: it knows the routing token (sent in a header
// over TLS, a bearer) and it holds the private half of the key it asks to have bound -- a
// signature over a server challenge, the token hash, the purpose and the new public key, so a
// signature made for one purpose, token or key is worth nothing for another. A key change needs
// the old key's signature over the same challenge (`RotateFromOld`) or the owner's reset.
//
// The challenge is stateless: `issued_at | nonce | MAC`, the MAC keyed with a secret only the
// control plane knows, so issuing one costs no storage (an unauthenticated endpoint that wrote a
// row per call is the shape `channel_challenges` once had to be fixed for).

/// How long a server challenge is accepted after it was minted.
pub const ENROL_CHALLENGE_TTL_SECS: u64 = 120;

/// Wire size of a server challenge: `issued_at(u64 BE) | nonce(16) | mac(32)`.
pub const ENROL_CHALLENGE_LEN: usize = 8 + 16 + 32;

/// A server challenge for the enrolment exchange.
pub type EnrolChallenge = [u8; ENROL_CHALLENGE_LEN];

/// What the signature on an enrolment request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolPurpose {
    /// Signed by the key to be bound: "I hold this key and want it bound to this token".
    Bind,
    /// Signed by the key currently bound, over the new key: "replace me with that one".
    RotateFromOld,
    /// Like `Bind`, and the signature also covers the digest of the owner's one-time reset code
    /// ([`reset_code_digest`]): the code is not a loose field that could be swapped or replayed.
    BindWithCode,
}

impl EnrolPurpose {
    fn label(self) -> &'static [u8] {
        match self {
            EnrolPurpose::Bind => b"bind",
            EnrolPurpose::RotateFromOld => b"rotate-from-old",
            EnrolPurpose::BindWithCode => b"bind-with-reset-code",
        }
    }
}

/// A reset code as typed: case and any separator or blank do not matter.
pub fn normalize_reset_code(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

/// What a `BindWithCode` signature covers of the code.
pub fn reset_code_digest(code: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest([b"ct-agent-reset-code-digest:v1".as_slice(), normalize_reset_code(code).as_bytes()].concat()).into()
}

fn enrol_mac(secret: &[u8; 32], issued_at: u64, nonce: &[u8; 16]) -> [u8; 32] {
    Sha256::digest(
        Preimage::new(b"ct-agent-enrol-challenge:v1")
            .fixed(secret)
            .u64(issued_at)
            .fixed(nonce)
            .finish(),
    )
    .into()
}

/// Mint a challenge at `now` from a fresh `nonce`.
pub fn enrol_challenge_mint(secret: &[u8; 32], now: UnixSeconds, nonce: &[u8; 16]) -> EnrolChallenge {
    let mut out = [0u8; ENROL_CHALLENGE_LEN];
    out[..8].copy_from_slice(&now.to_be_bytes());
    out[8..24].copy_from_slice(nonce);
    out[24..].copy_from_slice(&enrol_mac(secret, now, nonce));
    out
}

/// Whether `challenge` was minted with `secret`, at most [`ENROL_CHALLENGE_TTL_SECS`] ago (and
/// not more than [`CLOCK_SKEW_SECS`] in the future).
pub fn enrol_challenge_check(secret: &[u8; 32], challenge: &EnrolChallenge, now: UnixSeconds) -> bool {
    let issued_at = u64::from_be_bytes(challenge[..8].try_into().expect("8 bytes"));
    let nonce: [u8; 16] = challenge[8..24].try_into().expect("16 bytes");
    let mac_ok = crate::ct::eq(&challenge[24..], &enrol_mac(secret, issued_at, &nonce));
    mac_ok
        && issued_at <= now.saturating_add(CLOCK_SKEW_SECS)
        && now.saturating_sub(issued_at) <= ENROL_CHALLENGE_TTL_SECS
}

/// The routing token's hash as bindings and the control plane name it: `sha256(token)`.
pub fn token_hash(token: &[u8]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// Canonical bytes both keys sign in the enrolment exchange.
pub fn enrol_signing_bytes(
    challenge: &EnrolChallenge,
    token_hash: &[u8; 32],
    purpose: EnrolPurpose,
    new_pubkey: &[u8; 32],
) -> Vec<u8> {
    enrol_signing_bytes_with_code(challenge, token_hash, purpose, new_pubkey, None)
}

/// [`enrol_signing_bytes`] plus, for `BindWithCode`, the digest of the reset code.
pub fn enrol_signing_bytes_with_code(
    challenge: &EnrolChallenge,
    token_hash: &[u8; 32],
    purpose: EnrolPurpose,
    new_pubkey: &[u8; 32],
    code: Option<&str>,
) -> Vec<u8> {
    let p = Preimage::new(b"ct-agent-enrol:v1")
        .fixed(challenge)
        .fixed(token_hash)
        .var_bytes(purpose.label())
        .fixed(new_pubkey);
    match (purpose, code) {
        (EnrolPurpose::BindWithCode, Some(c)) => p.fixed(&reset_code_digest(c)).finish(),
        // A code-less BindWithCode signs a digest nobody can match.
        (EnrolPurpose::BindWithCode, None) => p.fixed(&[0u8; 32]).finish(),
        _ => p.finish(),
    }
}

/// Sign a `BindWithCode` request as the new key.
pub fn sign_enrol_with_code(
    signing_key: &SigningKey,
    challenge: &EnrolChallenge,
    token_hash: &[u8; 32],
    new_pubkey: &[u8; 32],
    code: &str,
) -> [u8; 64] {
    signing_key
        .sign(&enrol_signing_bytes_with_code(challenge, token_hash, EnrolPurpose::BindWithCode, new_pubkey, Some(code)))
        .to_bytes()
}

/// Whether `signature` is the new key's `BindWithCode` signature for exactly this request and code.
pub fn verify_enrol_with_code(
    new_pubkey: &[u8; 32],
    challenge: &EnrolChallenge,
    token_hash: &[u8; 32],
    code: &str,
    signature: &[u8; 64],
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(new_pubkey) else {
        return false;
    };
    vk.verify_strict(
        &enrol_signing_bytes_with_code(challenge, token_hash, EnrolPurpose::BindWithCode, new_pubkey, Some(code)),
        &Signature::from_bytes(signature),
    )
    .is_ok()
}

// ---------------------------------------------------------------------------------------------
// Signed state notes: what the control plane hands an edge to keep and to report back
// ---------------------------------------------------------------------------------------------
//
// An edge tells the control plane what it holds so that a database restored from an older copy
// notices. A report is only evidence when it cannot be made up: the control plane signs every
// value it hands out (own domain tag, own database id) and believes only its own signatures. An
// edge can therefore PROVE a restore -- it holds something this database never issued -- but not
// invent one.

/// The random id of one control-plane database. A restored copy keeps it; another installation
/// has another.
pub type DbId = [u8; 16];

/// "This database had issued `counter` changes when it signed this."
pub fn db_note_bytes(db_id: &DbId, counter: u64) -> Vec<u8> {
    Preimage::new(b"ct-agent-db-note:v1").fixed(db_id).u64(counter).finish()
}

/// One change of a tunnel's key state (a first bind, a rotation, a reset, a transfer, an operator's
/// floor): a random id the database made for it and remembers.
pub type ChangeId = [u8; 16];

/// "In database `db_id`, tunnel `token_hash` has floor `floor`; its key state last changed at
/// change number `seq`, as change `change`." A larger `seq` replaces a smaller one whatever the
/// floors say (that is how a floor is lowered). `change` is how a restore is proven: a database
/// that never made that change is not the one that signed this -- whatever its counters say.
pub fn floor_note_bytes(db_id: &DbId, token_hash: &[u8; 32], floor: u64, seq: u64, change: &ChangeId) -> Vec<u8> {
    Preimage::new(b"ct-agent-floor-note:v2").fixed(db_id).fixed(token_hash).u64(floor).u64(seq).fixed(change).finish()
}

pub fn sign_note(signing_key: &SigningKey, bytes: &[u8]) -> [u8; 64] {
    signing_key.sign(bytes).to_bytes()
}

/// Whether `signature` over `bytes` is by one of `issuers`.
pub fn verify_note(issuers: &[[u8; 32]], bytes: &[u8], signature: &[u8; 64]) -> bool {
    let sig = Signature::from_bytes(signature);
    issuers
        .iter()
        .filter_map(|k| VerifyingKey::from_bytes(k).ok())
        .any(|vk| vk.verify_strict(bytes, &sig).is_ok())
}

/// Sign an enrolment request as `signing_key` (the new key for `Bind`, the old one for
/// `RotateFromOld`).
pub fn sign_enrol(
    signing_key: &SigningKey,
    challenge: &EnrolChallenge,
    token_hash: &[u8; 32],
    purpose: EnrolPurpose,
    new_pubkey: &[u8; 32],
) -> [u8; 64] {
    signing_key
        .sign(&enrol_signing_bytes(challenge, token_hash, purpose, new_pubkey))
        .to_bytes()
}

/// Whether `signature` is `signer_pubkey`'s signature for exactly this request.
pub fn verify_enrol(
    signer_pubkey: &[u8; 32],
    challenge: &EnrolChallenge,
    token_hash: &[u8; 32],
    purpose: EnrolPurpose,
    new_pubkey: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(signer_pubkey) else {
        return false;
    };
    vk.verify_strict(
        &enrol_signing_bytes(challenge, token_hash, purpose, new_pubkey),
        &Signature::from_bytes(signature),
    )
    .is_ok()
}

#[cfg(test)]
mod enrol_tests {
    use super::*;

    const SECRET: [u8; 32] = [7; 32];

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    #[test]
    fn a_challenge_is_good_for_two_minutes_and_only_with_its_secret() {
        let c = enrol_challenge_mint(&SECRET, 1_000, &[1; 16]);
        assert!(enrol_challenge_check(&SECRET, &c, 1_000));
        assert!(enrol_challenge_check(&SECRET, &c, 1_000 + ENROL_CHALLENGE_TTL_SECS));
        assert!(!enrol_challenge_check(&SECRET, &c, 1_000 + ENROL_CHALLENGE_TTL_SECS + 1), "expired");
        assert!(!enrol_challenge_check(&SECRET, &c, 1_000 - CLOCK_SKEW_SECS - 1), "from the future");
        assert!(!enrol_challenge_check(&[8; 32], &c, 1_000), "another secret");
        let mut forged = c;
        forged[3] ^= 1; // a later timestamp with the old MAC
        assert!(!enrol_challenge_check(&SECRET, &forged, 1_000));
        let mut renonced = c;
        renonced[9] ^= 1;
        assert!(!enrol_challenge_check(&SECRET, &renonced, 1_000));
    }

    #[test]
    fn a_signature_is_for_one_challenge_token_purpose_and_new_key() {
        let new = key(1);
        let new_pub = new.verifying_key().to_bytes();
        let c = enrol_challenge_mint(&SECRET, 1_000, &[1; 16]);
        let th = token_hash(b"token-a");
        let sig = sign_enrol(&new, &c, &th, EnrolPurpose::Bind, &new_pub);
        assert!(verify_enrol(&new_pub, &c, &th, EnrolPurpose::Bind, &new_pub, &sig));
        let other_c = enrol_challenge_mint(&SECRET, 1_001, &[1; 16]);
        assert!(!verify_enrol(&new_pub, &other_c, &th, EnrolPurpose::Bind, &new_pub, &sig), "another challenge");
        assert!(!verify_enrol(&new_pub, &c, &token_hash(b"token-b"), EnrolPurpose::Bind, &new_pub, &sig), "another token");
        assert!(!verify_enrol(&new_pub, &c, &th, EnrolPurpose::RotateFromOld, &new_pub, &sig), "another purpose");
        let elsewhere = key(2).verifying_key().to_bytes();
        assert!(!verify_enrol(&new_pub, &c, &th, EnrolPurpose::Bind, &elsewhere, &sig), "another key to bind");
        assert!(!verify_enrol(&elsewhere, &c, &th, EnrolPurpose::Bind, &new_pub, &sig), "another signer");
    }

    #[test]
    fn a_code_signature_covers_the_code_and_normalises_its_spelling() {
        let k = key(4);
        let pubkey = k.verifying_key().to_bytes();
        let c = enrol_challenge_mint(&SECRET, 1_000, &[1; 16]);
        let th = token_hash(b"token-a");
        let sig = sign_enrol_with_code(&k, &c, &th, &pubkey, "abcd-efgh-2345");
        assert!(verify_enrol_with_code(&pubkey, &c, &th, "ABCD EFGH 2345", &sig), "case and separators do not matter");
        assert!(!verify_enrol_with_code(&pubkey, &c, &th, "ABCD-EFGH-2346", &sig), "another code");
        // A plain Bind signature is not a code signature, and the other way round.
        let plain = sign_enrol(&k, &c, &th, EnrolPurpose::Bind, &pubkey);
        assert!(!verify_enrol_with_code(&pubkey, &c, &th, "ABCD-EFGH-2345", &plain));
        assert!(!verify_enrol(&pubkey, &c, &th, EnrolPurpose::Bind, &pubkey, &sig));
    }

    #[test]
    fn enrolment_signatures_never_verify_as_registration_proofs_and_back() {
        let k = key(3);
        let pubkey = k.verifying_key().to_bytes();
        let c = enrol_challenge_mint(&SECRET, 1_000, &[1; 16]);
        let th = token_hash(b"token-a");
        let sig = sign_enrol(&k, &c, &th, EnrolPurpose::Bind, &pubkey);
        // As a v2 registration signature over the same bytes' worth of nonce: different domain.
        let nonce = [0u8; 32];
        assert!(verify_registration_v2_sig(&pubkey, b"token-a", &nonce, &sig).is_err());
    }

    fn verify_registration_v2_sig(
        pubkey: &[u8; 32],
        token: &[u8],
        nonce: &[u8; 32],
        sig: &[u8; 64],
    ) -> Result<(), ()> {
        let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| ())?;
        vk.verify_strict(
            &registration_challenge_bytes_v2(nonce, token, &[0u8; CHANNEL_BINDING_LEN]),
            &Signature::from_bytes(sig),
        )
        .map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::Credential;
    use crate::{AgentId, TenantId};

    fn test_binding(
        sk: &SigningKey,
        tunnel_id: &str,
        token: &[u8],
        issued_at: UnixSeconds,
        expires_at: UnixSeconds,
    ) -> SignedAgentBinding {
        let binding = AgentBinding {
            tunnel_id: tunnel_id.into(),
            token_hash: Sha256::digest(token).into(),
            agent_pubkey: sk.verifying_key().to_bytes(),
            issued_at,
            expires_at,
        };
        SignedAgentBinding::mint(sk, binding)
    }

    #[test]
    fn verify_binding_accepts_a_valid_binding() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let issuer = sk.verifying_key().to_bytes();
        let signed = test_binding(&sk, "tunnel-a", b"token-a", 0, 1_000);
        assert_eq!(verify_binding(&[issuer], &signed, b"token-a", 500), Ok(()));
    }

    #[test]
    fn verify_binding_accepts_the_second_issuer_in_the_list() {
        let sk1 = SigningKey::from_bytes(&[11u8; 32]);
        let sk2 = SigningKey::from_bytes(&[12u8; 32]);
        let issuer1 = sk1.verifying_key().to_bytes();
        let issuer2 = sk2.verifying_key().to_bytes();
        let signed = test_binding(&sk2, "tunnel-a", b"token-a", 0, 1_000);
        assert_eq!(
            verify_binding(&[issuer1, issuer2], &signed, b"token-a", 500),
            Ok(())
        );
    }

    #[test]
    fn verify_binding_rejects_an_unknown_issuer() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let other = SigningKey::from_bytes(&[13u8; 32])
            .verifying_key()
            .to_bytes();
        let signed = test_binding(&sk, "tunnel-a", b"token-a", 0, 1_000);
        assert_eq!(
            verify_binding(&[other], &signed, b"token-a", 500),
            Err(AgentBindingError::UnknownIssuer)
        );
    }

    #[test]
    fn verify_binding_rejects_a_binding_minted_for_a_different_token() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let issuer = sk.verifying_key().to_bytes();
        let signed = test_binding(&sk, "tunnel-a", b"token-a", 0, 1_000);
        assert_eq!(
            verify_binding(&[issuer], &signed, b"token-b", 500),
            Err(AgentBindingError::TokenMismatch)
        );
    }

    #[test]
    fn verify_binding_rejects_at_the_expiry_boundary() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let issuer = sk.verifying_key().to_bytes();
        let signed = test_binding(&sk, "tunnel-a", b"token-a", 0, 1_000);
        assert_eq!(
            verify_binding(&[issuer], &signed, b"token-a", 1_000),
            Err(AgentBindingError::Expired)
        );
    }

    #[test]
    fn verify_binding_allows_issued_at_within_skew_and_rejects_just_beyond() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let issuer = sk.verifying_key().to_bytes();
        let now = 1_000u64;

        let within = test_binding(
            &sk,
            "tunnel-a",
            b"token-a",
            now + CLOCK_SKEW_SECS,
            now + 10_000,
        );
        assert_eq!(verify_binding(&[issuer], &within, b"token-a", now), Ok(()));

        let beyond = test_binding(
            &sk,
            "tunnel-a",
            b"token-a",
            now + CLOCK_SKEW_SECS + 1,
            now + 10_000,
        );
        assert_eq!(
            verify_binding(&[issuer], &beyond, b"token-a", now),
            Err(AgentBindingError::IssuedInFuture)
        );
    }

    #[test]
    fn verify_registration_accepts_the_bound_agent_key_over_the_challenge() {
        let issuer_sk = SigningKey::from_bytes(&[21u8; 32]);
        let issuer = issuer_sk.verifying_key().to_bytes();
        let agent_sk = SigningKey::from_bytes(&[22u8; 32]);
        let token: &[u8] = b"token-a";
        let nonce = [7u8; 32];

        let binding = AgentBinding {
            tunnel_id: "tunnel-a".into(),
            token_hash: Sha256::digest(token).into(),
            agent_pubkey: agent_sk.verifying_key().to_bytes(),
            issued_at: 0,
            expires_at: 1_000,
        };
        let signed = SignedAgentBinding::mint(&issuer_sk, binding);
        let sig = sign_registration(&agent_sk, &nonce, token);
        assert_eq!(
            verify_registration(&[issuer], &signed, token, &nonce, &sig, 500),
            Ok(())
        );
    }

    #[test]
    fn verify_registration_rejects_a_challenge_signed_by_a_foreign_key() {
        let issuer_sk = SigningKey::from_bytes(&[21u8; 32]);
        let issuer = issuer_sk.verifying_key().to_bytes();
        let agent_sk = SigningKey::from_bytes(&[22u8; 32]);
        let foreign_sk = SigningKey::from_bytes(&[23u8; 32]);
        let token: &[u8] = b"token-a";
        let nonce = [7u8; 32];

        let binding = AgentBinding {
            tunnel_id: "tunnel-a".into(),
            token_hash: Sha256::digest(token).into(),
            agent_pubkey: agent_sk.verifying_key().to_bytes(),
            issued_at: 0,
            expires_at: 1_000,
        };
        let signed = SignedAgentBinding::mint(&issuer_sk, binding);
        let sig = sign_registration(&foreign_sk, &nonce, token);
        assert_eq!(
            verify_registration(&[issuer], &signed, token, &nonce, &sig, 500),
            Err(AgentBindingError::BadSignature)
        );
    }

    #[test]
    fn verify_registration_rejects_a_mismatched_nonce() {
        let issuer_sk = SigningKey::from_bytes(&[21u8; 32]);
        let issuer = issuer_sk.verifying_key().to_bytes();
        let agent_sk = SigningKey::from_bytes(&[22u8; 32]);
        let token: &[u8] = b"token-a";
        let nonce = [7u8; 32];
        let other_nonce = [8u8; 32];

        let binding = AgentBinding {
            tunnel_id: "tunnel-a".into(),
            token_hash: Sha256::digest(token).into(),
            agent_pubkey: agent_sk.verifying_key().to_bytes(),
            issued_at: 0,
            expires_at: 1_000,
        };
        let signed = SignedAgentBinding::mint(&issuer_sk, binding);
        let sig = sign_registration(&agent_sk, &nonce, token);
        assert_eq!(
            verify_registration(&[issuer], &signed, token, &other_nonce, &sig, 500),
            Err(AgentBindingError::BadSignature)
        );
    }

    #[test]
    fn identity_point_is_weak_and_rejected_by_verify_strict() {
        let mut weak_bytes = [0u8; 32];
        weak_bytes[0] = 1;
        let vk =
            VerifyingKey::from_bytes(&weak_bytes).expect("identity point parses as a valid key");
        assert!(vk.is_weak(), "identity point must be flagged as weak");
        let sig = Signature::from_bytes(&[0u8; 64]);
        assert!(
            vk.verify_strict(b"anything", &sig).is_err(),
            "verify_strict must reject a weak key"
        );
    }

    #[test]
    fn verify_binding_rejects_an_issuer_that_is_a_weak_key() {
        let mut weak_bytes = [0u8; 32];
        weak_bytes[0] = 1;
        let binding = AgentBinding {
            tunnel_id: "tunnel-a".into(),
            token_hash: Sha256::digest(b"token-a").into(),
            agent_pubkey: weak_bytes,
            issued_at: 0,
            expires_at: 1_000,
        };
        let signed = SignedAgentBinding {
            binding,
            signature: [0u8; 64],
        };
        assert_eq!(
            verify_binding(&[weak_bytes], &signed, b"token-a", 500),
            Err(AgentBindingError::UnknownIssuer)
        );
    }

    #[test]
    fn encode_decode_roundtrip() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let signed = test_binding(&sk, "tunnel-a", b"token-a", 0, 1_000);
        let bytes = signed.encode();
        let back = SignedAgentBinding::decode(&bytes).expect("decode");
        assert_eq!(back, signed);
    }

    #[test]
    fn decode_rejects_oversized_input() {
        let bytes = vec![0u8; MAX_ENCODED_LEN + 1];
        assert_eq!(
            SignedAgentBinding::decode(&bytes),
            Err(AgentBindingError::Malformed)
        );
    }

    #[test]
    fn decode_rejects_a_truncated_section() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let signed = test_binding(&sk, "tunnel-a", b"token-a", 0, 1_000);
        let mut bytes = signed.encode();
        bytes.truncate(bytes.len() - 1);
        assert_eq!(
            SignedAgentBinding::decode(&bytes),
            Err(AgentBindingError::Malformed)
        );
    }

    #[test]
    fn credential_signature_does_not_verify_as_a_binding_domain_separation() {
        let sk = SigningKey::from_bytes(&[33u8; 32]);
        let issuer = sk.verifying_key().to_bytes();
        let credential = Credential {
            tenant: TenantId("tenant-1".into()),
            agent: AgentId("agent-1".into()),
            expires_at: 9_999,
        };
        let cred_signature = sk.sign(&credential.signing_bytes()).to_bytes();

        let binding = AgentBinding {
            tunnel_id: "tunnel-a".into(),
            token_hash: Sha256::digest(b"token-a").into(),
            agent_pubkey: issuer,
            issued_at: 0,
            expires_at: 9_999,
        };
        let signed = SignedAgentBinding {
            binding,
            signature: cred_signature,
        };
        assert_eq!(
            verify_binding(&[issuer], &signed, b"token-a", 100),
            Err(AgentBindingError::UnknownIssuer)
        );
    }

    #[test]
    fn v2_challenge_accepts_the_bound_key_on_the_same_channel() {
        let issuer_sk = SigningKey::from_bytes(&[11u8; 32]);
        let agent_sk = SigningKey::from_bytes(&[12u8; 32]);
        let issuer = issuer_sk.verifying_key().to_bytes();
        let token = b"token-a";
        let signed = test_binding(&agent_sk, "tunnel-a", token, 0, 1_000);
        let signed = SignedAgentBinding::mint(&issuer_sk, signed.binding);
        let (nonce, channel) = ([7u8; 32], [9u8; 32]);
        let sig = sign_registration_v2(&agent_sk, &nonce, token, &channel);
        assert_eq!(
            verify_registration_v2(&[issuer], &signed, token, &nonce, &channel, &sig, 500),
            Ok(())
        );
    }

    /// Finding 6: a proof an agent made on its connection to a hostile edge must not
    /// verify on the connection the hostile edge opens to a real one.
    #[test]
    fn v2_challenge_made_on_another_channel_is_rejected() {
        let issuer_sk = SigningKey::from_bytes(&[11u8; 32]);
        let agent_sk = SigningKey::from_bytes(&[12u8; 32]);
        let issuer = issuer_sk.verifying_key().to_bytes();
        let token = b"token-a";
        let signed = SignedAgentBinding::mint(
            &issuer_sk,
            test_binding(&agent_sk, "tunnel-a", token, 0, 1_000).binding,
        );
        let nonce = [7u8; 32];
        let sig = sign_registration_v2(&agent_sk, &nonce, token, &[1u8; 32]);
        assert_eq!(
            verify_registration_v2(&[issuer], &signed, token, &nonce, &[2u8; 32], &sig, 500),
            Err(AgentBindingError::BadSignature)
        );
    }

    #[test]
    fn v1_and_v2_challenges_never_verify_as_each_other() {
        let issuer_sk = SigningKey::from_bytes(&[11u8; 32]);
        let agent_sk = SigningKey::from_bytes(&[12u8; 32]);
        let issuer = issuer_sk.verifying_key().to_bytes();
        let token = b"token-a";
        let signed = SignedAgentBinding::mint(
            &issuer_sk,
            test_binding(&agent_sk, "tunnel-a", token, 0, 1_000).binding,
        );
        let (nonce, channel) = ([7u8; 32], [9u8; 32]);
        let v1 = sign_registration(&agent_sk, &nonce, token);
        assert_eq!(
            verify_registration_v2(&[issuer], &signed, token, &nonce, &channel, &v1, 500),
            Err(AgentBindingError::BadSignature)
        );
        let v2 = sign_registration_v2(&agent_sk, &nonce, token, &channel);
        assert_eq!(
            verify_registration(&[issuer], &signed, token, &nonce, &v2, 500),
            Err(AgentBindingError::BadSignature)
        );
    }

    #[test]
    fn v2_challenge_bytes_are_domain_nonce_token_channel() {
        let bytes = registration_challenge_bytes_v2(&[1u8; 32], b"tok", &[2u8; 32]);
        let expected = Preimage::new(b"ct-agent-reg:v2")
            .fixed(&[1u8; 32])
            .var_bytes(b"tok")
            .fixed(&[2u8; 32])
            .finish();
        assert_eq!(bytes, expected);
        assert_ne!(bytes, registration_challenge_bytes(&[1u8; 32], b"tok"));
    }

    #[test]
    fn notes_verify_only_for_what_was_signed_and_by_whom() {
        let k = SigningKey::from_bytes(&[3; 32]);
        let other = SigningKey::from_bytes(&[4; 32]);
        let issuers = [k.verifying_key().to_bytes()];
        let db = [7u8; 16];
        let th = [9u8; 32];
        let f = sign_note(&k, &floor_note_bytes(&db, &th, 100, 5, &[1; 16]));
        assert!(verify_note(&issuers, &floor_note_bytes(&db, &th, 100, 5, &[1; 16]), &f));
        assert!(!verify_note(&issuers, &floor_note_bytes(&db, &th, 101, 5, &[1; 16]), &f), "floor");
        assert!(!verify_note(&issuers, &floor_note_bytes(&db, &th, 100, 6, &[1; 16]), &f), "seq");
        assert!(!verify_note(&issuers, &floor_note_bytes(&db, &th, 100, 5, &[2; 16]), &f), "another change");
        assert!(!verify_note(&issuers, &floor_note_bytes(&[8u8; 16], &th, 100, 5, &[1; 16]), &f), "another database");
        assert!(!verify_note(&issuers, &floor_note_bytes(&db, &[1u8; 32], 100, 5, &[1; 16]), &f), "another tunnel");
        let g = sign_note(&other, &floor_note_bytes(&db, &th, 100, 5, &[1; 16]));
        assert!(!verify_note(&issuers, &floor_note_bytes(&db, &th, 100, 5, &[1; 16]), &g), "another key");
        // The two kinds never stand in for each other.
        let d = sign_note(&k, &db_note_bytes(&db, 5));
        assert!(verify_note(&issuers, &db_note_bytes(&db, 5), &d));
        assert!(!verify_note(&issuers, &floor_note_bytes(&db, &th, 5, 0, &[1; 16]), &d));
    }
}
