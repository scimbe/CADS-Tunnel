//! Published test vectors and refusals of `ct-seal/1`. Needs `--features ct-wrap`.
//!
//! The vectors (`tests/golden/seal.vectors.txt`) list every secret seed, the order in which the
//! generator is drawn, the header and the first entry in clear hex, and the SHA-256 of body,
//! signature and whole envelope. With the seeds, an independent implementation of the format
//! in the module text reproduces the hashes byte for byte.

mod support;

use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_topology::seal::*;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use support::golden::{check, hex};

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn author(seed: u8) -> HybridSigningKey {
    HybridSigningKey::from_secret_bytes(&[seed; 64])
}

fn recipient(seed: u8) -> RecipientSecret {
    RecipientSecret::new(Zeroizing::new([seed; 32]), MlKemKeypair::from_seed(&[seed; 64]))
}

fn ctx(kind: Kind, serial: u64) -> Context {
    Context { topology: [0x11; 32], kind, object: [0x22; 32], epoch: 1, serial }
}

fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

fn pubs(rs: &[&RecipientSecret]) -> Vec<RecipientPublic> {
    rs.iter().map(|r| r.public().clone()).collect()
}

const MARK: &[u8] = b"MARKER-name-of-a-service-and-a-target";

fn data(len: usize) -> Vec<u8> {
    let mut v = MARK.to_vec();
    v.resize(len, 0xAB);
    v
}

#[test]
fn published_vectors() {
    let a = author(7);
    let (r1, r2, r3) = (recipient(1), recipient(2), recipient(3));
    let mut out = String::new();
    out.push_str("# ct-seal/1 test vectors. Generator: ChaCha20Rng::seed_from_u64(seed); draw order: content key, per recipient (ascending fingerprint) ML-KEM m and noise seed, ML-DSA randomness.\n");
    out.push_str("# author secret = 64 x seed byte; recipient x25519 secret = 32 x seed byte; recipient ml-kem seed = 64 x seed byte\n");
    for (name, seed, author_seed, rec_seeds, kind, serial, len) in [("slice-one-recipient", 100u64, 7u8, vec![1u8], Kind::Slice, 3u64, 300usize), ("report-three-recipients", 101, 7, vec![1, 2, 3], Kind::Report, 9, 20_000)] {
        let rs: Vec<&RecipientSecret> = rec_seeds.iter().map(|s| match s { 1 => &r1, 2 => &r2, _ => &r3 }).collect();
        let c = ctx(kind, serial);
        let pt = data(len);
        let env = seal(&a, &pubs(&rs), &c, &pt, &mut rng(seed)).unwrap();
        out.push_str(&format!("\n[{name}]\nrng-seed {seed}\nauthor-seed {author_seed}\nrecipient-seeds {rec_seeds:?}\nplaintext-len {len}\nplaintext-pattern marker-then-0xab\n"));
        out.push_str(&format!("author-public-sha256 {}\n", hex(&sha(&a.public().encode()))));
        for r in &rs {
            out.push_str(&format!("recipient-fingerprint {}\n", hex(&r.public().fingerprint())));
        }
        let hd = unverified_header(&env).unwrap().0;
        out.push_str(&format!("key-commitment {}\n", hex(&hd.key_commitment)));
        out.push_str(&format!("bucket {}\nenvelope-len {}\nheader {}\nauthor-fp {}\n", hd.bucket, env.len(), hex(&env[..HEADER_LEN]), hex(&env[HEADER_LEN..HEADER_LEN + 32])));
        let e0 = HEADER_LEN + 32;
        out.push_str(&format!("entry0 {}\n", hex(&env[e0..e0 + ENTRY_LEN])));
        let b0 = e0 + hd.recipients.len() * ENTRY_LEN;
        let b1 = b0 + hd.bucket + 16;
        out.push_str(&format!("body-sha256 {}\nsig-sha256 {}\nenvelope-sha256 {}\n", hex(&sha(&env[b0..b1])), hex(&sha(&env[b1..])), hex(&sha(&env))));
        for r in &rs {
            assert_eq!(*open(&env, r, &c, a.public()).unwrap(), pt, "every recipient opens");
        }
    }
    check("seal.vectors.txt", &out);
}

#[test]
fn what_the_store_sees_and_what_it_does_not() {
    let a = author(7);
    let (r1, r2) = (recipient(1), recipient(2));
    let c = ctx(Kind::Slice, 5);
    let env = seal(&a, &pubs(&[&r1, &r2]), &c, &data(300), &mut rng(1)).unwrap();
    let h = unverified_header(&env).unwrap().0;
    assert_eq!((h.suite, h.context, h.bucket, h.recipients.len()), (SUITE_1, c, 16 << 10, 2));
    assert_eq!(h.author, a.public().fingerprint());
    assert!(h.recipients[0] < h.recipients[1]);
    // The content is nowhere in the bytes the store holds.
    assert!(!env.windows(MARK.len()).any(|w| w == MARK));
    // Another content of another length in the same bucket looks the same size.
    let other = seal(&a, &pubs(&[&r1, &r2]), &c, &vec![9u8; 5000], &mut rng(2)).unwrap();
    assert_eq!(env.len(), other.len());
    // A fresh content key and fresh randomness: sealing the same content twice differs.
    assert_ne!(env, seal(&a, &pubs(&[&r1, &r2]), &c, &data(300), &mut rng(3)).unwrap());
}

#[test]
fn only_the_recipients_open_and_the_operator_cannot() {
    let a = author(7);
    let (r1, r2, op) = (recipient(1), recipient(2), recipient(9));
    let c = ctx(Kind::Slice, 5);
    let env = seal(&a, &pubs(&[&r1]), &c, &data(300), &mut rng(1)).unwrap();
    assert!(open(&env, &r1, &c, a.public()).is_ok());
    assert_eq!(open(&env, &r2, &c, a.public()), Err(SealError::NotARecipient));
    assert_eq!(open(&env, &op, &c, a.public()), Err(SealError::NotARecipient));
    // A key pair whose fingerprint matches only in the X25519 half or only in the ML-KEM half is another recipient.
    let half = RecipientSecret::new(Zeroizing::new([1; 32]), MlKemKeypair::from_seed(&[2; 64]));
    assert_eq!(open(&env, &half, &c, a.public()), Err(SealError::NotARecipient));
    // The author's own key is not a recipient key either.
    assert_ne!(r1.public().fingerprint(), a.public().fingerprint());
}

#[test]
fn objects_recipients_and_revisions_cannot_be_swapped() {
    let a = author(7);
    let (r1, r2) = (recipient(1), recipient(2));
    let c = ctx(Kind::Slice, 5);
    let env = seal(&a, &pubs(&[&r1]), &c, &data(300), &mut rng(1)).unwrap();
    // Asked for another revision, another place, another topology, another epoch or another kind: refused by name.
    for (what, bad) in [
        ("serial", Context { serial: 6, ..c }),
        ("object", Context { object: [0x23; 32], ..c }),
        ("topology", Context { topology: [0x12; 32], ..c }),
        ("epoch", Context { epoch: 2, ..c }),
        ("kind", Context { kind: Kind::Claim, ..c }),
    ] {
        assert_eq!(open(&env, &r1, &bad, a.public()), Err(SealError::ContextMismatch(what)), "{what}");
    }
    // Written by another key.
    assert_eq!(open(&env, &r1, &c, author(8).public()), Err(SealError::WrongAuthor));

    // Another author *with a valid signature* over a spliced envelope: wraps and body are bound to
    // header, author and recipient, not only to the signature.
    let other = seal(&a, &pubs(&[&r1]), &Context { serial: 6, ..c }, &data(300), &mut rng(2)).unwrap();
    let resign = |bytes: &[u8]| {
        let signed = &bytes[..bytes.len() - ct_common::ctwrap::hybrid_sig::HybridSignature::WIRE_LEN];
        let mut v = signed.to_vec();
        v.extend_from_slice(&a.sign(SIG_DOMAIN, signed, &mut rng(99)).unwrap().encode());
        v
    };
    let e0 = HEADER_LEN + 32;
    // Entries of revision 5 under the header of revision 6.
    let mut spliced = env.clone();
    spliced[..HEADER_LEN].copy_from_slice(&other[..HEADER_LEN]);
    assert_eq!(open(&resign(&spliced), &r1, &Context { serial: 6, ..c }, a.public()), Err(SealError::Decrypt), "entry moved to another revision");
    // The entry of one object in another object's envelope (same header, same recipient).
    let mut moved = other.clone();
    moved[e0..e0 + ENTRY_LEN].copy_from_slice(&env[e0..e0 + ENTRY_LEN]);
    assert_eq!(open(&resign(&moved), &r1, &Context { serial: 6, ..c }, a.public()), Err(SealError::Decrypt));
    // The body of one object in another's envelope.
    let b0 = e0 + ENTRY_LEN;
    let mut body_moved = other.clone();
    body_moved[b0..b0 + (16 << 10) + 16].copy_from_slice(&env[b0..b0 + (16 << 10) + 16]);
    assert_eq!(open(&resign(&body_moved), &r1, &Context { serial: 6, ..c }, a.public()), Err(SealError::Decrypt));

    // A recipient entry written for r1 cannot be claimed by r2 by renaming it.
    let two = seal(&a, &pubs(&[&r1, &r2]), &c, &data(300), &mut rng(3)).unwrap();
    let mut renamed = two.clone();
    let fp2 = r2.public().fingerprint();
    let h = unverified_header(&two).unwrap().0;
    let i1 = h.recipients.iter().position(|f| *f == r1.public().fingerprint()).unwrap();
    let i2 = 1 - i1;
    // put r1's entry body under r2's name, keeping the order canonical by swapping whole entries
    let s1 = e0 + i1 * ENTRY_LEN;
    let s2 = e0 + i2 * ENTRY_LEN;
    renamed[s2 + 32..s2 + ENTRY_LEN].copy_from_slice(&two[s1 + 32..s1 + ENTRY_LEN]);
    assert_eq!(open(&resign(&renamed), &r2, &c, a.public()), Err(SealError::Decrypt));
    assert_eq!(fp2, h.recipients[i2]);
}

#[test]
fn an_unknown_suite_or_kind_is_refused_before_any_key_operation() {
    let a = author(7);
    let r1 = recipient(1);
    let c = ctx(Kind::Slice, 5);
    let env = seal(&a, &pubs(&[&r1]), &c, &data(10), &mut rng(1)).unwrap();
    for s in [0u8, 2, 3, 255] {
        let mut e = env.clone();
        e[4] = s;
        assert_eq!(open(&e, &r1, &c, a.public()), Err(SealError::UnknownSuite(s)));
        assert_eq!(unverified_header(&e), Err(SealError::UnknownSuite(s)));
    }
    for k in [0u8, 5, 255] {
        let mut e = env.clone();
        e[5] = k;
        assert_eq!(open(&e, &r1, &c, a.public()), Err(SealError::UnknownKind(k)));
    }
    let mut e = env.clone();
    e[0] ^= 1;
    assert_eq!(open(&e, &r1, &c, a.public()), Err(SealError::Malformed("magic")));
    let mut e = env.clone();
    e[6] = 4;
    assert_eq!(open(&e, &r1, &c, a.public()), Err(SealError::Malformed("bucket")));
    let mut e = env.clone();
    e[7] = 0;
    e[8] = 0;
    assert_eq!(open(&e, &r1, &c, a.public()), Err(SealError::NoRecipients));
    let mut e = env.clone();
    e[7] = 1;
    assert_eq!(open(&e, &r1, &c, a.public()), Err(SealError::TooManyRecipients));
}

#[test]
fn every_region_is_protected_by_the_signature_and_shortened_or_extended_bytes_are_refused() {
    let a = author(7);
    let (r1, r2) = (recipient(1), recipient(2));
    let c = ctx(Kind::Slice, 5);
    let env = seal(&a, &pubs(&[&r1, &r2]), &c, &data(300), &mut rng(1)).unwrap();
    let e0 = HEADER_LEN + 32;
    let b0 = e0 + 2 * ENTRY_LEN;
    let s0 = b0 + (16 << 10) + 16;
    // One flipped bit in the header, author, each entry part, body and signature.
    for pos in [9, 41, 73, 81, 100, HEADER_LEN - 1, HEADER_LEN, e0, e0 + 40, e0 + 32 + 1088 + 5, e0 + ENTRY_LEN + 2000, b0, b0 + 9000, s0 - 1, s0 + 1, s0 + 100, env.len() - 1] {
        let mut e = env.clone();
        e[pos] ^= 0x01;
        let got = open(&e, &r1, &c, a.public());
        assert!(got.is_err(), "bit at {pos} must not open");
    }
    for len in [0, 10, HEADER_LEN + 31, env.len() - 1] {
        assert!(matches!(open(&env[..len], &r1, &c, a.public()), Err(SealError::Malformed(_))), "truncated to {len}");
    }
    let mut longer = env.clone();
    longer.push(0);
    assert_eq!(open(&longer, &r1, &c, a.public()), Err(SealError::Malformed("length")));
    // Flipping a bit of the signature or of anything signed is a signature failure, not a decryption failure.
    let mut e = env.clone();
    e[b0 + 5] ^= 1;
    assert_eq!(open(&e, &r1, &c, a.public()), Err(SealError::BadSignature));
    let mut e = env.clone();
    let last = e.len() - 1;
    e[last] ^= 1;
    assert_eq!(open(&e, &r1, &c, a.public()), Err(SealError::BadSignature));
    let mut e = env.clone();
    e[s0] = 99; // unknown signature algorithm byte
    assert_eq!(open(&e, &r1, &c, a.public()), Err(SealError::Malformed("signature")));
}

#[test]
fn limits_buckets_and_recipient_rules() {
    let a = author(7);
    let r1 = recipient(1);
    let c = ctx(Kind::Draft, 1);
    let size = |n: usize| unverified_header(&seal(&a, &pubs(&[&r1]), &c, &vec![1u8; n], &mut rng(1)).unwrap()).unwrap().0.bucket;
    assert_eq!(size(0), 16 << 10);
    assert_eq!(size((16 << 10) - 4), 16 << 10);
    assert_eq!(size((16 << 10) - 3), 64 << 10);
    assert_eq!(size((64 << 10) - 4), 64 << 10);
    assert_eq!(size((64 << 10) - 3), 256 << 10);
    assert_eq!(size((256 << 10) - 4), 256 << 10);
    assert_eq!(size((256 << 10) - 3), 1024 << 10);
    assert_eq!(size(MAX_PLAINTEXT), 1024 << 10);
    assert_eq!(seal(&a, &pubs(&[&r1]), &c, &vec![1u8; MAX_PLAINTEXT + 1], &mut rng(1)), Err(SealError::TooLarge));
    let full = seal(&a, &pubs(&[&r1]), &c, &vec![7u8; MAX_PLAINTEXT], &mut rng(1)).unwrap();
    assert_eq!(open(&full, &r1, &c, a.public()).unwrap().len(), MAX_PLAINTEXT);
    assert!(open(&seal(&a, &pubs(&[&r1]), &c, &[], &mut rng(1)).unwrap(), &r1, &c, a.public()).unwrap().is_empty());

    assert_eq!(seal(&a, &[], &c, b"x", &mut rng(1)), Err(SealError::NoRecipients));
    let dup = pubs(&[&r1, &r1]);
    assert_eq!(seal(&a, &dup, &c, b"x", &mut rng(1)), Err(SealError::DuplicateRecipient));
    let many: Vec<RecipientSecret> = (0..=MAX_RECIPIENTS as u8).map(|i| recipient(i + 20)).collect();
    let all: Vec<RecipientPublic> = many.iter().map(|r| r.public().clone()).collect();
    assert_eq!(seal(&a, &all, &c, b"x", &mut rng(1)), Err(SealError::TooManyRecipients));
    let at_max = seal(&a, &all[..MAX_RECIPIENTS], &c, b"x", &mut rng(1)).unwrap();
    assert_eq!(&open(&at_max, &many[MAX_RECIPIENTS - 1], &c, a.public()).unwrap()[..], b"x");
    // The order the caller lists the recipients in does not show.
    let (r2, r3) = (recipient(2), recipient(3));
    let one = seal(&a, &pubs(&[&r1, &r2, &r3]), &c, b"x", &mut rng(5)).unwrap();
    let two = seal(&a, &pubs(&[&r3, &r1, &r2]), &c, b"x", &mut rng(5)).unwrap();
    assert_eq!(one, two);
}

#[test]
fn a_recipient_key_and_the_wrong_expectation_fail_the_same_way() {
    // The cryptographic failures after the signature are one error: the caller learns nothing about which check failed.
    let a = author(7);
    let r1 = recipient(1);
    let c = ctx(Kind::Slice, 5);
    let env = seal(&a, &pubs(&[&r1]), &c, b"x", &mut rng(1)).unwrap();
    // Same fingerprint claimed with other secret keys is impossible by construction (the fingerprint is of the public keys),
    // so the wrong-key case is a recipient that holds the right public X25519 but a different ML-KEM secret.
    let e0 = HEADER_LEN + 32;
    let mut bad_ct = env.clone();
    bad_ct[e0 + 40] ^= 1;
    let re = |bytes: &[u8]| {
        let signed = &bytes[..bytes.len() - ct_common::ctwrap::hybrid_sig::HybridSignature::WIRE_LEN];
        let mut v = signed.to_vec();
        v.extend_from_slice(&a.sign(SIG_DOMAIN, signed, &mut rng(99)).unwrap().encode());
        v
    };
    assert_eq!(open(&re(&bad_ct), &r1, &c, a.public()), Err(SealError::Decrypt), "a damaged ML-KEM ciphertext");
    let mut bad_noise = env.clone();
    bad_noise[e0 + 32 + 1088 + 3] ^= 1;
    assert_eq!(open(&re(&bad_noise), &r1, &c, a.public()), Err(SealError::Decrypt), "a damaged Noise message");
    let mut bad_tag = env.clone();
    let tag = e0 + ENTRY_LEN + (16 << 10) + 8;
    bad_tag[tag] ^= 1;
    assert_eq!(open(&re(&bad_tag), &r1, &c, a.public()), Err(SealError::Decrypt), "a damaged body");
}


/// The eight points of small order on Curve25519 in canonical form, and the non-canonical encodings
/// libsodium and RFC 7748 discussions list (u = p, p + 1, and the same with the unused top bit set).
const LOW_ORDER: [&str; 11] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
];

fn unhex32(h: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    for (i, b) in o.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}

#[test]
fn recipient_keys_of_small_order_are_refused_when_sealing() {
    let a = author(7);
    let good = recipient(1);
    let c = ctx(Kind::Slice, 1);
    assert!(seal(&a, &pubs(&[&good]), &c, b"x", &mut rng(1)).is_ok());
    for h in LOW_ORDER {
        let bad = RecipientPublic { x25519: unhex32(h), mlkem: good.public().mlkem.clone() };
        assert_eq!(seal(&a, &[good.public().clone(), bad.clone()], &c, b"x", &mut rng(1)), Err(SealError::LowOrderKey), "{h}");
        assert_eq!(seal(&a, &[bad], &c, b"x", &mut rng(1)), Err(SealError::LowOrderKey), "{h}");
    }
}

#[test]
fn the_store_verifies_the_header_or_knows_it_did_not() {
    let a = author(7);
    let (r1, r2) = (recipient(1), recipient(2));
    let c = ctx(Kind::Slice, 5);
    let env = seal(&a, &pubs(&[&r1, &r2]), &c, &data(300), &mut rng(1)).unwrap();
    let v = verified_header(&env, a.public()).unwrap();
    assert_eq!(v.fields(), &unverified_header(&env).unwrap().0);
    assert_eq!(v.fields().context, c);
    assert_eq!(v.fields().recipients.len(), 2);
    // Another author's key, a bit flipped anywhere that is signed, a damaged signature: no verified header.
    assert_eq!(verified_header(&env, author(8).public()), Err(SealError::WrongAuthor));
    for pos in [9, 100, HEADER_LEN + 3, HEADER_LEN + 40, env.len() - 5] {
        let mut e = env.clone();
        e[pos] ^= 1;
        assert!(verified_header(&e, a.public()).is_err(), "{pos}");
        // The unverified reading is happy with it unless the shape breaks: that is its name.
        if pos < env.len() - 5 {
            assert!(unverified_header(&e).is_ok());
        }
    }
}
