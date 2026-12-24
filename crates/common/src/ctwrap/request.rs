//! Hybrid signed requests: how an agent authenticates to the control plane on the routes of
//! the `legacy-forward` profile once classical signatures count as broken.
//!
//! An OIDC bearer token is an RS256 or ES256 signature. Under the model of decision 30
//! (RSA and elliptic curves broken, ML-KEM-768 and ML-DSA-65 intact) anyone can make one, so
//! on these routes a token authenticates nothing. What authenticates a request is a hybrid
//! signature ([`super::hybrid_sig`]: Ed25519 **and** ML-DSA-65) by the key the request speaks
//! for, over exactly this request:
//!
//! ```text
//! domain   "ct-wrap-request-v1"   (an endorsement: "ct-wrap-endorse-v1")
//! message  u32 LE len ‖ METHOD ‖ u32 LE len ‖ path?query ‖ SHA-256(body) ‖
//!          timestamp (u64 LE, unix seconds) ‖ nonce (16)
//! ```
//!
//! and travels in one header:
//!
//! ```text
//! ct-wrap-auth: v1.<timestamp>.<nonce hex>.<key fingerprint hex>.<signature hex>
//! ```
//!
//! The verifier looks the key up itself (for a channel's routes: the operator key in the
//! channel's descriptor, which hashes to the channel id) and compares its fingerprint with
//! the one in the header; the header never carries a key. A request is accepted once: the
//! verifier keeps `(fingerprint, nonce)` for as long as a timestamp can be in the window
//! ([`MAX_SKEW_SECS`] either way) and refuses a pair it has seen. Method, path, query and
//! body are bound, so a recorded header fits no other request.
//!
//! What is deliberately not bound is the host: the objects these routes store are themselves
//! signed by the operator and name their channel, so a request replayed to another control
//! plane within the window stores there what the operator signed for that channel anyway.

use sha2::{Digest, Sha256};

use super::hybrid_sig::{HybridPublicKey, HybridSignature, HybridSigningKey};

/// Name of the header that carries a [`RequestAuth`].
pub const AUTH_HEADER: &str = "ct-wrap-auth";
/// Name of the header that carries an endorsement: a second [`RequestAuth`] over the same
/// request, made by a key the account already registered (see `ct_control_plane::wrap`).
pub const ENDORSE_HEADER: &str = "ct-wrap-endorse";
/// How far a request's timestamp may be from the verifier's clock, either way.
pub const MAX_SKEW_SECS: u64 = 120;
/// Longest header value [`RequestAuth::parse`] looks at.
pub const MAX_HEADER_LEN: usize = 8 * 1024;

const VERSION: &str = "v1";
const DOMAIN_REQUEST: &[u8] = b"ct-wrap-request-v1";
const DOMAIN_ENDORSE: &[u8] = b"ct-wrap-endorse-v1";

/// What a [`RequestAuth`] is for. The two purposes sign under different domains, so one is
/// never valid as the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The request itself, signed by the key it speaks for.
    Request,
    /// A second signature by a key already registered for the account.
    Endorsement,
}

impl Purpose {
    fn domain(self) -> &'static [u8] {
        match self {
            Purpose::Request => DOMAIN_REQUEST,
            Purpose::Endorsement => DOMAIN_ENDORSE,
        }
    }
}

/// Why a signed request was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestAuthError {
    /// The header is not `v1.<timestamp>.<nonce>.<fingerprint>.<signature>`.
    Malformed,
    /// The header names another key than the one this request has to be signed with.
    WrongKey,
    /// The timestamp is outside the window: `(request, verifier)` in unix seconds.
    Skew(u64, u64),
    /// One of the two signature halves does not verify.
    BadSignature,
    /// Signing failed.
    Sign(String),
}

impl std::fmt::Display for RequestAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestAuthError::Malformed => write!(f, "signed request: malformed {AUTH_HEADER} header"),
            RequestAuthError::WrongKey => write!(f, "signed request: not signed with the key of this channel"),
            RequestAuthError::Skew(at, now) => write!(
                f,
                "signed request: timestamp {at} is more than {MAX_SKEW_SECS} s from this clock ({now}); check the time on both hosts"
            ),
            RequestAuthError::BadSignature => write!(f, "signed request: the hybrid signature does not verify"),
            RequestAuthError::Sign(e) => write!(f, "signed request: cannot sign: {e}"),
        }
    }
}

impl std::error::Error for RequestAuthError {}

/// The proof one request carries: who signed, when, a nonce, and the hybrid signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAuth {
    /// Unix seconds at the signer.
    pub timestamp: u64,
    /// 16 random bytes, never reused by the signer.
    pub nonce: [u8; 16],
    /// Fingerprint of the signing key ([`HybridPublicKey::fingerprint`]).
    pub key_fingerprint: [u8; 32],
    /// Signature over [`signing_bytes`].
    pub signature: HybridSignature,
}

/// The bytes both signature halves cover (before the hybrid frame adds its own domain and key
/// binding). `path_and_query` is the request target exactly as sent: the path, and `?query`
/// if there is one.
pub fn signing_bytes(method: &str, path_and_query: &str, body: &[u8], timestamp: u64, nonce: &[u8; 16]) -> Vec<u8> {
    signing_bytes_for_digest(method, path_and_query, &Sha256::digest(body).into(), timestamp, nonce)
}

/// [`signing_bytes`] for a body known by its SHA-256 only (the check of a signature before the
/// body is read: the digest is then compared with the body that arrives).
pub fn signing_bytes_for_digest(method: &str, path_and_query: &str, body_sha256: &[u8; 32], timestamp: u64, nonce: &[u8; 16]) -> Vec<u8> {
    let method = method.to_ascii_uppercase();
    let mut out = Vec::with_capacity(8 + method.len() + path_and_query.len() + 32 + 8 + 16);
    out.extend_from_slice(&(method.len() as u32).to_le_bytes());
    out.extend_from_slice(method.as_bytes());
    out.extend_from_slice(&(path_and_query.len() as u32).to_le_bytes());
    out.extend_from_slice(path_and_query.as_bytes());
    out.extend_from_slice(body_sha256);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(nonce);
    out
}

impl RequestAuth {
    /// Sign one request. `nonce` must be fresh random bytes; `ml_dsa_randomness` feeds the
    /// hedged ML-DSA signature.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        key: &HybridSigningKey,
        purpose: Purpose,
        method: &str,
        path_and_query: &str,
        body: &[u8],
        timestamp: u64,
        nonce: [u8; 16],
        ml_dsa_randomness: [u8; 32],
    ) -> Result<Self, RequestAuthError> {
        let message = signing_bytes(method, path_and_query, body, timestamp, &nonce);
        let signature = key
            .sign_with_randomness(purpose.domain(), &message, ml_dsa_randomness)
            .map_err(|e| RequestAuthError::Sign(e.to_string()))?;
        Ok(Self { timestamp, nonce, key_fingerprint: key.public().fingerprint(), signature })
    }

    /// The header value.
    pub fn to_header(&self) -> String {
        format!(
            "{VERSION}.{}.{}.{}.{}",
            self.timestamp,
            crate::hex::encode(&self.nonce),
            crate::hex::encode(&self.key_fingerprint),
            crate::hex::encode(&self.signature.encode())
        )
    }

    /// Parse a header value. Exactly one spelling is accepted: lowercase hex, a decimal
    /// timestamp without sign or leading zeros, no surrounding space.
    pub fn parse(header: &str) -> Result<Self, RequestAuthError> {
        if header.len() > MAX_HEADER_LEN {
            return Err(RequestAuthError::Malformed);
        }
        let mut parts = header.split('.');
        let mut next = || parts.next().ok_or(RequestAuthError::Malformed);
        let (version, timestamp, nonce, fingerprint, signature) = (next()?, next()?, next()?, next()?, next()?);
        if parts.next().is_some() || version != VERSION {
            return Err(RequestAuthError::Malformed);
        }
        let canonical_hex = |s: &str| s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !canonical_hex(nonce) || !canonical_hex(fingerprint) || !canonical_hex(signature) {
            return Err(RequestAuthError::Malformed);
        }
        let digits = !timestamp.is_empty() && timestamp.bytes().all(|b| b.is_ascii_digit());
        if !digits || (timestamp.len() > 1 && timestamp.starts_with('0')) {
            return Err(RequestAuthError::Malformed);
        }
        let timestamp: u64 = timestamp.parse().map_err(|_| RequestAuthError::Malformed)?;
        let nonce: [u8; 16] = crate::hex::decode(nonce)
            .and_then(|n| <[u8; 16]>::try_from(n).ok())
            .ok_or(RequestAuthError::Malformed)?;
        let key_fingerprint = crate::hex::decode_32(fingerprint).ok_or(RequestAuthError::Malformed)?;
        let signature = crate::hex::decode(signature)
            .and_then(|s| HybridSignature::decode(&s).ok())
            .ok_or(RequestAuthError::Malformed)?;
        Ok(Self { timestamp, nonce, key_fingerprint, signature })
    }

    /// Verify against the key this request has to be signed with, the request as received and
    /// the verifier's clock. Replay within the window is the caller's part: remember
    /// `(key_fingerprint, nonce)` after this returned `Ok` and refuse a pair seen before.
    pub fn verify(
        &self,
        key: &HybridPublicKey,
        purpose: Purpose,
        method: &str,
        path_and_query: &str,
        body: &[u8],
        now: u64,
    ) -> Result<(), RequestAuthError> {
        self.verify_with_digest(key, purpose, method, path_and_query, &Sha256::digest(body).into(), now)
    }

    /// [`Self::verify`] with the SHA-256 of the body instead of the body: the signature is
    /// checked before the body is read, and the caller must then compare the digest with the body.
    pub fn verify_with_digest(
        &self,
        key: &HybridPublicKey,
        purpose: Purpose,
        method: &str,
        path_and_query: &str,
        body_sha256: &[u8; 32],
        now: u64,
    ) -> Result<(), RequestAuthError> {
        if key.fingerprint() != self.key_fingerprint {
            return Err(RequestAuthError::WrongKey);
        }
        if self.timestamp.abs_diff(now) > MAX_SKEW_SECS {
            return Err(RequestAuthError::Skew(self.timestamp, now));
        }
        let message = signing_bytes_for_digest(method, path_and_query, body_sha256, self.timestamp, &self.nonce);
        key.verify(purpose.domain(), &message, &self.signature).map_err(|_| RequestAuthError::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctwrap::hybrid_sig::{MLDSA65_SIG_LEN, SigAlg};

    fn key(seed: u8) -> HybridSigningKey {
        HybridSigningKey::from_secret_bytes(&[seed; 64])
    }

    const NOW: u64 = 1_800_000_000;
    const PATH: &str = "/me/wrap/channels/ab/members";
    const BODY: &[u8] = br#"{"grant":"00"}"#;

    fn signed(k: &HybridSigningKey) -> RequestAuth {
        RequestAuth::sign(k, Purpose::Request, "POST", PATH, BODY, NOW, [7; 16], [9; 32]).unwrap()
    }

    #[test]
    fn the_signature_can_be_checked_on_the_digest_before_the_body_is_read() {
        use sha2::{Digest, Sha256};
        let k = key(1);
        let auth = signed(&k);
        let digest: [u8; 32] = Sha256::digest(BODY).into();
        assert_eq!(auth.verify_with_digest(k.public(), Purpose::Request, "POST", PATH, &digest, NOW), Ok(()));
        let other: [u8; 32] = Sha256::digest(b"other").into();
        assert_eq!(auth.verify_with_digest(k.public(), Purpose::Request, "POST", PATH, &other, NOW), Err(RequestAuthError::BadSignature));
    }

    #[test]
    fn a_signed_request_verifies_and_survives_the_header() {
        let k = key(1);
        let auth = signed(&k);
        let header = auth.to_header();
        assert!(header.len() < MAX_HEADER_LEN, "{} bytes", header.len());
        let parsed = RequestAuth::parse(&header).unwrap();
        assert_eq!(parsed, auth);
        assert_eq!(parsed.verify(k.public(), Purpose::Request, "post", PATH, BODY, NOW + MAX_SKEW_SECS), Ok(()));
        assert_eq!(parsed.verify(k.public(), Purpose::Request, "POST", PATH, BODY, NOW - MAX_SKEW_SECS), Ok(()));
    }

    #[test]
    fn method_path_query_body_time_nonce_and_purpose_are_each_bound() {
        let k = key(1);
        let auth = signed(&k);
        let bad = Err(RequestAuthError::BadSignature);
        assert_eq!(auth.verify(k.public(), Purpose::Request, "GET", PATH, BODY, NOW), bad);
        assert_eq!(auth.verify(k.public(), Purpose::Request, "POST", "/me/wrap/channels/ab/invitations", BODY, NOW), bad);
        assert_eq!(auth.verify(k.public(), Purpose::Request, "POST", &format!("{PATH}?x=1"), BODY, NOW), bad);
        assert_eq!(auth.verify(k.public(), Purpose::Request, "POST", PATH, br#"{"grant":"01"}"#, NOW), bad);
        assert_eq!(auth.verify(k.public(), Purpose::Endorsement, "POST", PATH, BODY, NOW), bad);
        let mut other_time = auth.clone();
        other_time.timestamp += 1;
        assert_eq!(other_time.verify(k.public(), Purpose::Request, "POST", PATH, BODY, NOW), bad);
        let mut other_nonce = auth.clone();
        other_nonce.nonce[0] ^= 1;
        assert_eq!(other_nonce.verify(k.public(), Purpose::Request, "POST", PATH, BODY, NOW), bad);
        // The length prefixes keep method and path apart.
        let shifted = RequestAuth::sign(&k, Purpose::Request, "POST/", "me", BODY, NOW, [7; 16], [9; 32]).unwrap();
        assert_eq!(shifted.verify(k.public(), Purpose::Request, "POST", "/me", BODY, NOW), bad);
    }

    #[test]
    fn a_request_outside_the_window_or_under_another_key_is_refused() {
        let k = key(1);
        let auth = signed(&k);
        let late = NOW + MAX_SKEW_SECS + 1;
        assert_eq!(auth.verify(k.public(), Purpose::Request, "POST", PATH, BODY, late), Err(RequestAuthError::Skew(NOW, late)));
        let early = NOW - MAX_SKEW_SECS - 1;
        assert_eq!(auth.verify(k.public(), Purpose::Request, "POST", PATH, BODY, early), Err(RequestAuthError::Skew(NOW, early)));
        assert_eq!(auth.verify(key(2).public(), Purpose::Request, "POST", PATH, BODY, NOW), Err(RequestAuthError::WrongKey));
        // The fingerprint in the header is a hint for the lookup, not the authority: naming the
        // right key over another key's signature does not verify.
        let mut forged = signed(&key(2));
        forged.key_fingerprint = k.public().fingerprint();
        assert_eq!(forged.verify(k.public(), Purpose::Request, "POST", PATH, BODY, NOW), Err(RequestAuthError::BadSignature));
    }

    /// The model of decision 30: Ed25519 is broken, so the attacker can produce the Ed25519
    /// half for any message under the victim's key. Without the ML-DSA half that is nothing.
    #[test]
    fn a_forged_classical_half_alone_is_refused() {
        let k = key(1);
        let honest = signed(&k);
        let other_request = RequestAuth::sign(&k, Purpose::Request, "POST", "/me/wrap/channels/ab/revocations", BODY, NOW, [7; 16], [9; 32]).unwrap();
        // The attacker's best case: a perfectly valid Ed25519 half for the request it wants
        // (taken here from the key itself), next to an ML-DSA half it could only copy.
        let mut bytes = other_request.signature.encode();
        let honest_bytes = honest.signature.encode();
        let pq = bytes.len() - MLDSA65_SIG_LEN;
        bytes[pq..].copy_from_slice(&honest_bytes[pq..]);
        assert_eq!(bytes[0], SigAlg::Ed25519MlDsa65.as_byte());
        let forged = RequestAuth { signature: HybridSignature::decode(&bytes).unwrap(), ..other_request };
        assert_eq!(
            forged.verify(k.public(), Purpose::Request, "POST", "/me/wrap/channels/ab/revocations", BODY, NOW),
            Err(RequestAuthError::BadSignature)
        );
    }

    #[test]
    fn the_header_has_one_spelling() {
        let header = signed(&key(1)).to_header();
        assert!(RequestAuth::parse(&header).is_ok());
        let parts: Vec<&str> = header.split('.').collect();
        let with = |i: usize, v: &str| {
            let mut p: Vec<String> = parts.iter().map(|s| s.to_string()).collect();
            p[i] = v.to_string();
            p.join(".")
        };
        for broken in [
            String::new(),
            "v1".to_string(),
            with(0, "v2"),
            with(1, ""),
            with(1, "01800000000"),
            with(1, "+1800000000"),
            with(1, "18446744073709551616"),
            with(2, "07"),
            with(2, &parts[2].to_uppercase().replace('7', "A")),
            with(3, &parts[3][2..]),
            with(4, &parts[4][2..]),
            with(4, &format!("ff{}", &parts[4][2..])),
            format!("{header}.00"),
            format!(" {header}"),
            "x".repeat(MAX_HEADER_LEN + 1),
        ] {
            assert_eq!(RequestAuth::parse(&broken), Err(RequestAuthError::Malformed), "{:.40}", broken);
        }
    }
}
