//! The client's source address on the hop between the edge's front door and the control plane.
//!
//! The edge terminates TLS for the control plane's host name and then copies bytes, so the
//! control plane sees the edge as the peer of every request. Anything per-address in the
//! control plane (rate limits) is then one bucket for the whole internet. This module is the
//! one definition of how the edge hands the real address over and how the control plane
//! checks it, so the two sides cannot drift apart.
//!
//! # The frame
//!
//! A PROXY protocol v2 preamble (HAProxy's spec, section 2.2), written once by the edge as
//! the first bytes of the connection to the control plane, before anything else. It is not
//! HTTP-aware: keep-alive, upgrades (WebSocket), long polls and raw relaying are untouched,
//! because after the preamble the stream is the client's byte for byte. A per-request header
//! would need the edge to frame HTTP (to find request boundaries on a keep-alive connection
//! and to remove a client's own copy of the header), which a byte pipe cannot do.
//!
//! The frame carries the real source address, a port of `0`, the unspecified address of the
//! same family as destination, and one application TLV ([`TLV_MAC`], the range 0xE0-0xEF the
//! spec reserves for applications) with an HMAC-SHA-256 over the address, keyed by the secret
//! the edge and the control plane already share (the admin token). The control plane trusts
//! an address only when that MAC is valid: a client cannot write the frame at all (the edge
//! writes it before the client's first byte), and anything else that can reach the control
//! plane's port (loopback, a sibling container) does not hold the secret.
//!
//! # What the MAC does and does not protect against
//!
//! The key is derived from the admin token the edge and the control plane already share
//! ([`frame_key`]). The tag covers the address only, not a connection or a time.
//!
//! It protects against everything that **cannot read the hop** between the edge and the control
//! plane: a client (the edge writes the frame before the client's first byte, and request headers
//! are never an address), another process or container that merely reaches the control plane's
//! port, loopback.
//!
//! It does **not** protect against a party that can read the hop: the container or pod network
//! the two share (root on that host or node, a workload with raw-socket rights in that network
//! namespace, whoever operates the network in between). That hop is plain HTTP by design, and the
//! edge's other calls to the control plane carry the admin token itself in the clear on it. Such
//! a party therefore does not merely replay a captured frame: it reads the token, derives the
//! key and writes frames for any address it likes. Binding the tag to time or to the connection
//! would not change that, so it is not done; it would add only the failure mode of clock skew
//! between hosts (a freshness window narrow enough to matter turns an offset into "every request
//! unattributed") or of a source address that does not survive a NAT or service mesh. The
//! consequence of a forged address is bounded: the address is a rate-limit key (it grants no
//! access anywhere), so a forger can spend another address's per-address budget or hide among
//! many addresses; it cannot reach an account, a tunnel or a tunnel origin. An operator who does
//! not accept a hostile hop reads the edge→control-plane link over TLS or an overlay, which is
//! what protects the token as well.

use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The 12-byte PROXY v2 signature.
pub const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// Bytes of the fixed header: signature, version/command, family/protocol, length.
pub const V2_HEADER_LEN: usize = 16;
/// The largest frame body a receiver reads. Ours is at most 36 + 3 + 32 bytes.
pub const V2_MAX_BODY: usize = 512;
/// Application TLV type carrying the MAC.
pub const TLV_MAC: u8 = 0xE1;
const MAC_LABEL: &[u8] = b"ct-client-addr/1\0";
const KEY_LABEL: &[u8] = b"ct-client-addr/1 frame key";

/// The key the frame's MAC uses, derived from the shared admin token with a label of its own:
/// the token itself is never the key of anything but its own purpose, and a MAC seen on this hop
/// is not a MAC under the credential the two sides use for their other calls.
pub fn frame_key(admin_token: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(admin_token, KEY_LABEL)
}

/// Domain-separated MAC over the address (family tag, then the address bytes).
pub fn mac(key: &[u8; 32], ip: IpAddr) -> [u8; 32] {
    let mut msg = Vec::with_capacity(MAC_LABEL.len() + 17);
    msg.extend_from_slice(MAC_LABEL);
    match ip {
        IpAddr::V4(a) => {
            msg.push(4);
            msg.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            msg.push(6);
            msg.extend_from_slice(&a.octets());
        }
    }
    hmac_sha256(key, &msg)
}

/// The preamble the edge writes for a client at `ip`.
///
/// An IPv4-mapped IPv6 address is written as IPv4, so the receiver sees one spelling.
pub fn encode_v2(ip: IpAddr, key: &[u8; 32]) -> Vec<u8> {
    let ip = unmap(ip);
    let mut body = Vec::with_capacity(36 + 3 + 32);
    let fam = match ip {
        IpAddr::V4(a) => {
            body.extend_from_slice(&a.octets());
            body.extend_from_slice(&Ipv4Addr::UNSPECIFIED.octets());
            0x11u8
        }
        IpAddr::V6(a) => {
            body.extend_from_slice(&a.octets());
            body.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
            0x21u8
        }
    };
    body.extend_from_slice(&[0, 0, 0, 0]); // source and destination port: not carried
    body.push(TLV_MAC);
    body.extend_from_slice(&32u16.to_be_bytes());
    body.extend_from_slice(&mac(key, ip));
    let mut out = Vec::with_capacity(V2_HEADER_LEN + body.len());
    out.extend_from_slice(&V2_SIGNATURE);
    out.push(0x21); // version 2, command PROXY
    out.push(fam);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// The fixed 16-byte header of a frame: what the body that follows is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V2Header {
    pub command: u8,
    pub family_protocol: u8,
    pub body_len: usize,
}

/// Why a frame was not accepted as an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// Not a version 2 frame, or a command other than PROXY/LOCAL.
    Malformed,
    /// Longer than [`V2_MAX_BODY`]: the frame cannot be skipped safely.
    TooLong,
    /// A LOCAL frame (health check of the sender) or a family that is not TCP over IP.
    NoAddress,
    /// The MAC TLV is absent.
    NoMac,
    /// The MAC does not match any key: the edge's secret differs, or the sender is not the edge.
    BadMac,
}

/// Parse the fixed header. `None` when the 12 signature bytes do not match.
pub fn parse_header(h: &[u8; V2_HEADER_LEN]) -> Result<V2Header, Reject> {
    if h[..12] != V2_SIGNATURE {
        return Err(Reject::Malformed);
    }
    if h[12] >> 4 != 2 {
        return Err(Reject::Malformed);
    }
    let command = h[12] & 0x0f;
    if command > 1 {
        return Err(Reject::Malformed);
    }
    let body_len = u16::from_be_bytes([h[14], h[15]]) as usize;
    if body_len > V2_MAX_BODY {
        return Err(Reject::TooLong);
    }
    Ok(V2Header { command, family_protocol: h[13], body_len })
}

/// Check a frame's body against the keys (the current secret and, during a rotation, the
/// previous one). Every key is tried (no early exit), so timing does not say which matched.
pub fn verify_body(header: &V2Header, body: &[u8], keys: &[[u8; 32]]) -> Result<IpAddr, Reject> {
    if header.command == 0 {
        return Err(Reject::NoAddress);
    }
    let (ip, rest) = match header.family_protocol {
        0x11 if body.len() >= 12 => (IpAddr::V4(Ipv4Addr::new(body[0], body[1], body[2], body[3])), &body[12..]),
        0x21 if body.len() >= 36 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&body[..16]);
            (IpAddr::V6(Ipv6Addr::from(o)), &body[36..])
        }
        0x11 | 0x21 => return Err(Reject::Malformed),
        _ => return Err(Reject::NoAddress),
    };
    let tag = find_tlv(rest, TLV_MAC).ok_or(Reject::NoMac)?;
    let Ok(tag): Result<[u8; 32], _> = tag.try_into() else {
        return Err(Reject::BadMac);
    };
    let mut ok = false;
    for k in keys {
        ok |= ct_eq(&mac(k, ip), &tag);
    }
    if ok {
        Ok(ip)
    } else {
        Err(Reject::BadMac)
    }
}

fn find_tlv(mut tlvs: &[u8], want: u8) -> Option<&[u8]> {
    while tlvs.len() >= 3 {
        let ty = tlvs[0];
        let len = u16::from_be_bytes([tlvs[1], tlvs[2]]) as usize;
        let rest = &tlvs[3..];
        if rest.len() < len {
            return None;
        }
        if ty == want {
            return Some(&rest[..len]);
        }
        tlvs = &rest[len..];
    }
    None
}

/// The key a per-address limiter counts under: an IPv4-mapped IPv6 address is the IPv4 one,
/// and an IPv6 address is its /64 (the smallest block a subscriber is normally given, so one
/// subscriber cannot take a fresh bucket per address).
pub fn limiter_key(ip: IpAddr) -> IpAddr {
    match unmap(ip) {
        IpAddr::V6(a) => {
            let mut o = a.octets();
            o[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(o))
        }
        v4 => v4,
    }
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4),
        v4 => v4,
    }
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// HMAC-SHA-256 (RFC 2104). Written out over `sha2`, which this crate already has, so that
/// the edge and the control plane need no dependency for it that ct-common does not carry in
/// every build; checked against the RFC 4231 vectors below.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn hmac_matches_rfc4231_vectors() {
        // Test case 1 and 2 and 6 (key longer than the block size).
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    fn split(frame: &[u8]) -> (V2Header, &[u8]) {
        let h: [u8; 16] = frame[..16].try_into().unwrap();
        let hdr = parse_header(&h).unwrap();
        assert_eq!(frame.len(), 16 + hdr.body_len, "the length field is exact");
        (hdr, &frame[16..])
    }

    #[test]
    fn roundtrip_v4_and_v6() {
        for ip in ["203.0.113.9", "2001:db8:1:2:3:4:5:6"] {
            let ip: IpAddr = ip.parse().unwrap();
            let frame = encode_v2(ip, &KEY);
            let (h, b) = split(&frame);
            assert_eq!(verify_body(&h, b, &[KEY]), Ok(ip));
        }
    }

    #[test]
    fn a_mapped_address_is_written_as_v4() {
        let frame = encode_v2("::ffff:198.51.100.7".parse().unwrap(), &KEY);
        let (h, b) = split(&frame);
        assert_eq!(h.family_protocol, 0x11);
        assert_eq!(verify_body(&h, b, &[KEY]), Ok("198.51.100.7".parse().unwrap()));
    }

    #[test]
    fn a_frame_under_another_key_is_refused() {
        let frame = encode_v2("203.0.113.9".parse().unwrap(), &[8; 32]);
        let (h, b) = split(&frame);
        assert_eq!(verify_body(&h, b, &[KEY]), Err(Reject::BadMac));
    }

    #[test]
    fn the_previous_key_is_accepted_during_a_rotation() {
        let frame = encode_v2("203.0.113.9".parse().unwrap(), &[8; 32]);
        let (h, b) = split(&frame);
        assert!(verify_body(&h, b, &[KEY, [8; 32]]).is_ok());
    }

    #[test]
    fn a_changed_address_invalidates_the_mac() {
        let mut frame = encode_v2("203.0.113.9".parse().unwrap(), &KEY);
        frame[16 + 3] ^= 1; // another address, same tag
        let (h, b) = split(&frame);
        assert_eq!(verify_body(&h, b, &[KEY]), Err(Reject::BadMac));
    }

    #[test]
    fn a_frame_without_the_tag_is_refused() {
        // What a plain PROXY-protocol sender (an unauthenticated one) writes.
        let mut body = vec![203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&[0, 0, 0, 0]);
        body.truncate(12);
        let mut frame = V2_SIGNATURE.to_vec();
        frame.extend_from_slice(&[0x21, 0x11]);
        frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
        frame.extend_from_slice(&body);
        let (h, b) = split(&frame);
        assert_eq!(verify_body(&h, b, &[KEY]), Err(Reject::NoMac));
    }

    #[test]
    fn a_tag_of_the_wrong_length_is_refused_not_panicked_on() {
        let mut body = vec![203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&[TLV_MAC, 0, 4, 1, 2, 3, 4]);
        let mut frame = V2_SIGNATURE.to_vec();
        frame.extend_from_slice(&[0x21, 0x11]);
        frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
        frame.extend_from_slice(&body);
        let (h, b) = split(&frame);
        assert_eq!(verify_body(&h, b, &[KEY]), Err(Reject::BadMac));
    }

    #[test]
    fn a_truncated_tlv_is_refused() {
        let mut body = vec![203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&[TLV_MAC, 0, 200, 1]);
        let h = V2Header { command: 1, family_protocol: 0x11, body_len: body.len() };
        assert_eq!(verify_body(&h, &body, &[KEY]), Err(Reject::NoMac));
    }

    #[test]
    fn header_rules() {
        let mut h = [0u8; 16];
        h[..12].copy_from_slice(&V2_SIGNATURE);
        h[12] = 0x21;
        h[13] = 0x11;
        assert!(parse_header(&h).is_ok());
        h[12] = 0x11; // version 1
        assert_eq!(parse_header(&h), Err(Reject::Malformed));
        h[12] = 0x22; // unknown command
        assert_eq!(parse_header(&h), Err(Reject::Malformed));
        h[12] = 0x21;
        h[14] = 0xff;
        assert_eq!(parse_header(&h), Err(Reject::TooLong));
        h[14] = 0;
        h[0] = b'G';
        assert_eq!(parse_header(&h), Err(Reject::Malformed));
    }

    #[test]
    fn a_local_frame_carries_no_address() {
        let h = V2Header { command: 0, family_protocol: 0, body_len: 0 };
        assert_eq!(verify_body(&h, &[], &[KEY]), Err(Reject::NoAddress));
    }

    #[test]
    fn the_frame_key_is_derived_from_the_token_and_is_not_the_token() {
        let t = [7u8; 32];
        let k = frame_key(&t);
        assert_ne!(k, t, "the token itself is not the MAC key");
        assert_eq!(k, frame_key(&t));
        assert_ne!(k, frame_key(&[8u8; 32]));
        // A frame under the raw token does not verify under the derived key, and vice versa.
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let frame = encode_v2(ip, &t);
        let h = parse_header(frame[..16].try_into().unwrap()).unwrap();
        assert_eq!(verify_body(&h, &frame[16..], &[k]), Err(Reject::BadMac));
        let frame = encode_v2(ip, &k);
        let h = parse_header(frame[..16].try_into().unwrap()).unwrap();
        assert_eq!(verify_body(&h, &frame[16..], &[k]), Ok(ip));
    }

    #[test]
    fn limiter_key_counts_v6_per_64_and_unmaps_v4() {
        let a = limiter_key("2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap());
        let b = limiter_key("2001:db8:1:2:1:2:3:4".parse().unwrap());
        let c = limiter_key("2001:db8:1:3:1:2:3:4".parse().unwrap());
        assert_eq!(a, b, "one /64 is one bucket");
        assert_ne!(a, c, "another /64 is another");
        assert_eq!(limiter_key("::ffff:198.51.100.7".parse().unwrap()), "198.51.100.7".parse::<IpAddr>().unwrap());
        assert_eq!(limiter_key("198.51.100.7".parse().unwrap()), "198.51.100.7".parse::<IpAddr>().unwrap());
    }
}
