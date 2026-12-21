//! Edge-mesh heartbeat preimages (#287 v1, #983 v2), shared by the signer (`ct-edge`) and the
//! verifier (`ct-control-plane`) so the two cannot drift apart. Pure byte layouts, no I/O.

/// #287 v1: domain tag + length-prefixed `id` + bare `peer_addr`. Carries **no freshness**: a
/// captured signature stays valid forever (#983). Kept byte-for-byte for transition.
pub fn signing_bytes_v1(id: &str, peer_addr: &str) -> Vec<u8> {
    const DOMAIN: &[u8] = b"ct-edge-mesh-heartbeat-v1";
    let mut m = Vec::with_capacity(DOMAIN.len() + 8 + id.len() + peer_addr.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(&(id.len() as u64).to_le_bytes());
    m.extend_from_slice(id.as_bytes());
    m.extend_from_slice(peer_addr.as_bytes());
    m
}

/// #983 v2: the v1 fields plus a signed Unix timestamp and a monotonic sequence number, under
/// a new domain tag so a v1 signature can never verify as v2 (or the other way round). `ts`
/// bounds how long a captured body stays usable (the verifier's skew window); `seq` makes a
/// replay *inside* that window fail too. Both are inside the signed bytes: a timestamp only
/// checked alongside the signature would let an attacker resend an old signature with a
/// freshly claimed time. Every variable-length field is length-prefixed (v1 left `peer_addr`
/// bare) so field boundaries are unambiguous.
pub fn signing_bytes_v2(id: &str, peer_addr: &str, ts: i64, seq: u64) -> Vec<u8> {
    const DOMAIN: &[u8] = b"ct-edge-mesh-heartbeat-v2";
    let mut m = Vec::with_capacity(DOMAIN.len() + 8 + id.len() + 8 + peer_addr.len() + 16);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(&(id.len() as u64).to_le_bytes());
    m.extend_from_slice(id.as_bytes());
    m.extend_from_slice(&(peer_addr.len() as u64).to_le_bytes());
    m.extend_from_slice(peer_addr.as_bytes());
    m.extend_from_slice(&ts.to_le_bytes());
    m.extend_from_slice(&seq.to_le_bytes());
    m
}

/// #948: the preimage of an identity-key **rotation** request. Both the currently bound key
/// (authorising the change) and the new key (proving its holder exists) sign exactly these
/// bytes. Names the old and the new key and a signed `ts`, under its own domain tag, so a
/// heartbeat signature can never double as a rotation and a rotation signed for one id/key
/// pair is useless for any other. Variable-length `id` is length-prefixed.
pub fn signing_bytes_rotate(id: &str, old_pubkey: &[u8; 32], new_pubkey: &[u8; 32], ts: i64) -> Vec<u8> {
    const DOMAIN: &[u8] = b"ct-edge-mesh-rotate-v1";
    let mut m = Vec::with_capacity(DOMAIN.len() + 8 + id.len() + 64 + 8);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(&(id.len() as u64).to_le_bytes());
    m.extend_from_slice(id.as_bytes());
    m.extend_from_slice(old_pubkey);
    m.extend_from_slice(new_pubkey);
    m.extend_from_slice(&ts.to_le_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_and_v2_preimages_are_domain_separated_and_bind_every_field() {
        let base = signing_bytes_v2("e", "1.2.3.4:5", 100, 7);
        assert_ne!(signing_bytes_v1("e", "1.2.3.4:5"), base);
        assert_ne!(signing_bytes_v2("e", "1.2.3.4:5", 101, 7), base, "ts is signed");
        assert_ne!(signing_bytes_v2("e", "1.2.3.4:5", 100, 8), base, "seq is signed");
        assert_ne!(signing_bytes_v2("e", "1.2.3.4:6", 100, 7), base, "peer_addr is signed");
        // Field boundary: ("ab","c") must not collide with ("a","bc").
        assert_ne!(signing_bytes_v2("ab", "c", 1, 1), signing_bytes_v2("a", "bc", 1, 1));
    }

    #[test]
    fn v1_layout_is_unchanged() {
        let mut want = b"ct-edge-mesh-heartbeat-v1".to_vec();
        want.extend_from_slice(&1u64.to_le_bytes());
        want.extend_from_slice(b"eaddr");
        assert_eq!(signing_bytes_v1("e", "addr"), want);
    }

    #[test]
    fn rotate_preimage_is_domain_separated_and_binds_every_field_948() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let base = signing_bytes_rotate("e", &a, &b, 100);
        assert_ne!(base, signing_bytes_rotate("e", &b, &a, 100), "direction (old/new) is signed");
        assert_ne!(base, signing_bytes_rotate("e", &a, &b, 101), "ts is signed");
        assert_ne!(base, signing_bytes_rotate("f", &a, &b, 100), "id is signed");
        assert!(!base.starts_with(b"ct-edge-mesh-heartbeat"), "own domain tag");
    }
}
