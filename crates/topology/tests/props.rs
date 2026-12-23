//! Properties over generated topologies, and a fuzz-style test of the parsers: random and
//! mutated input must never panic, and whatever a decoder accepts has to re-encode to exactly
//! the bytes it was given.

mod support;
use ct_topology::canon::hash_bytes;
use ct_topology::compile::*;
use ct_topology::diff::{diff, widens};
use ct_topology::file::*;
use ct_topology::model::*;
use ct_topology::validate::*;
use std::collections::BTreeSet;
use support::*;

const ROUNDS: usize = 1500;

#[test]
fn canonical_bytes_round_trip_and_are_stable() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    for _ in 0..ROUNDS {
        let t = gen_raw(&mut r);
        let b = t.encode();
        assert_eq!(Topology::decode(&b).unwrap(), t);
        assert_eq!(Topology::decode(&b).unwrap().encode(), b);
        assert_eq!(t.encode(), b, "encoding is deterministic");
        assert_eq!(t.hash(), hash_bytes(&b));
    }
}

#[test]
fn the_file_round_trips_and_its_formatting_does_not_matter() {
    let mut r = Rng(42);
    for _ in 0..ROUNDS {
        let t = gen_raw(&mut r);
        let text = to_json(&t);
        let back = parse_json(&text).unwrap();
        assert_eq!(back, t);
        // Same content with all white space squeezed out has the same canonical bytes.
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let squeezed = serde_json::to_string(&v).unwrap();
        assert_eq!(parse_json(&squeezed).unwrap().hash(), t.hash());
    }
}

#[test]
fn every_proper_prefix_of_a_topology_is_refused() {
    let b = sample().encode();
    for cut in 0..b.len() {
        assert!(Topology::decode(&b[..cut]).is_err(), "prefix of {cut} bytes was accepted");
    }
    let mut longer = b.clone();
    longer.push(0);
    assert_eq!(Topology::decode(&longer).unwrap_err().reason, "trailing bytes");
}

#[test]
fn forged_counts_are_refused_without_looping() {
    let mut b = sample().encode();
    // "CTT" 2 | name(u32 3 + "lab") | node count at offset 4 + 4 + 3 = 11
    assert_eq!(&b[11..15], &3u32.to_le_bytes());
    b[11..15].copy_from_slice(&u32::MAX.to_le_bytes());
    let e = Topology::decode(&b).unwrap_err();
    assert_eq!(e.reason, "more elements than allowed");
    b[11..15].copy_from_slice(&(limits::MAX_NODES as u32).to_le_bytes());
    assert_eq!(Topology::decode(&b).unwrap_err().reason, "truncated");
    // A string that claims more bytes than the input has.
    let mut b = sample().encode();
    b[4..8].copy_from_slice(&30u32.to_le_bytes());
    assert!(Topology::decode(&b).is_err());
    assert!(Topology::decode(&vec![0u8; limits::MAX_INPUT_BYTES + 1]).unwrap_err().reason.contains("larger"));
}

#[test]
fn the_decoder_names_the_element_that_is_wrong() {
    let t = sample();
    // Service target of db with port 0.
    let mut b = t.encode();
    let port = 5432u16.to_le_bytes();
    let i = b.windows(2).rposition(|w| w == port).unwrap();
    b[i] = 0;
    b[i + 1] = 0;
    let e = Topology::decode(&b).unwrap_err();
    assert!(e.at.contains("node db") && e.at.contains("service postgres"), "{e}");
    // An invalid node name.
    let mut b = t.encode();
    let i = b.windows(3).position(|w| w == b"api").unwrap();
    b[i] = b'A';
    let e = Topology::decode(&b).unwrap_err();
    assert!(e.at.contains("node"), "{e}");
    // Nodes out of order: swap "api" and "db" keys' first bytes.
    let mut b = t.encode();
    let i = b.windows(3).position(|w| w == b"api").unwrap();
    b[i] = b'z';
    let e = Topology::decode(&b).unwrap_err();
    assert!(e.reason.contains("strictly increasing"), "{e}");
}

fn mutate_bytes(b: &[u8], r: &mut Rng) -> Vec<u8> {
    let mut v = b.to_vec();
    for _ in 0..1 + r.below(4) {
        match r.below(5) {
            0 if !v.is_empty() => {
                let i = r.below(v.len());
                v[i] ^= 1 << r.below(8);
            }
            1 if !v.is_empty() => {
                let i = r.below(v.len());
                v[i] = r.next() as u8;
            }
            2 if !v.is_empty() => v.truncate(r.below(v.len())),
            3 => {
                let i = r.below(v.len() + 1);
                v.insert(i, r.next() as u8);
            }
            _ if v.len() > 4 => {
                let i = r.below(v.len() - 4);
                v.splice(i..i + 4, 0xffff_ffffu32.to_le_bytes());
            }
            _ => {}
        }
    }
    v
}

#[test]
fn fuzz_the_canonical_decoder() {
    let mut r = Rng(7);
    let seeds: Vec<Vec<u8>> = (0..20).map(|_| gen_raw(&mut r).encode()).collect();
    let mut accepted = 0;
    for _ in 0..40_000 {
        let input = if r.chance(15) {
            (0..r.below(300)).map(|_| r.next() as u8).collect()
        } else {
            mutate_bytes(r.pick(&seeds), &mut r)
        };
        match Topology::decode(&input) {
            Ok(t) => {
                accepted += 1;
                assert_eq!(t.encode(), input, "accepted input is not canonical");
            }
            Err(e) => assert!(!e.reason.is_empty()),
        }
    }
    assert!(accepted > 0, "the mutations never produced a valid input; the test checks nothing");
}

#[test]
fn fuzz_the_file_reader() {
    let mut r = Rng(99);
    let mut accepted = 0;
    for _ in 0..4000 {
        let t = gen_raw(&mut r);
        let text = to_json(&t).into_bytes();
        let mutated = if r.chance(20) { text.clone() } else { mutate_bytes(&text, &mut r) };
        let s = String::from_utf8_lossy(&mutated).into_owned();
        match parse_json(&s) {
            Ok(back) => {
                accepted += 1;
                // Whatever is accepted is a topology whose own text reads back to itself.
                assert_eq!(parse_json(&to_json(&back)).unwrap(), back);
            }
            Err(e) => assert!(!e.to_string().is_empty()),
        }
    }
    assert!(accepted > 0);
}

#[test]
fn validate_never_panics_and_compile_refuses_exactly_the_invalid() {
    let mut r = Rng(5);
    let (mut valid, mut invalid) = (0, 0);
    for _ in 0..ROUNDS * 2 {
        let t = gen_raw(&mut r);
        let f = validate(&t);
        let res = compile(&t, &Instances::new());
        if is_valid(&f) {
            valid += 1;
            assert!(res.is_ok());
        } else {
            invalid += 1;
            assert!(matches!(res, Err(CompileError::Invalid(_))));
            assert!(f.iter().all(|x| !x.element.is_empty() && !x.message.is_empty()));
        }
    }
    assert!(valid > 100 && invalid > 100, "generator is lopsided: {valid}/{invalid}");
}

#[test]
fn admissions_follow_the_topology_and_never_both_ways() {
    let mut r = Rng(11);
    for _ in 0..ROUNDS {
        let t = gen_valid(&mut r);
        let plan = compile(&t, &full_instances(&t)).unwrap();
        let adm = plan.admissions();
        for c in &plan.channels {
            assert!(!c.initiators.is_empty());
            assert_eq!(c.builders as usize, c.initiators.len());
            // One acceptor per channel, and it does not also open on it.
            assert!(!c.initiators.contains(&c.key.acceptor));
            assert_eq!(adm.iter().filter(|a| a.channel == c.key && a.role == Role::Accept).count(), 1);
        }
        // The channel exists because the topology has a connection from that node to that node.
        for a in &adm {
            let conn = &t.connections[&a.channel.connection];
            match a.role {
                Role::Accept => assert_eq!(conn.acceptor(), &a.member.node),
                Role::Initiate => assert!(conn.initiators().contains(&&a.member.node)),
            }
        }
        // may_open(x, y) is true exactly when some connection says x's node opens to y's node.
        let slots: BTreeSet<Slot> = adm.iter().map(|a| a.member.clone()).collect();
        for x in &slots {
            for y in &slots {
                let stated = t.connections.values().any(|c| c.acceptor() == &y.node && c.initiators().contains(&&x.node));
                assert_eq!(plan.may_open(x, y), stated, "{x:?} -> {y:?}");
            }
        }
    }
}

#[test]
fn diff_is_empty_exactly_when_equal_and_marks_everything_that_adds_an_admission() {
    let mut r = Rng(77);
    let (mut grew, mut changed) = (0, 0);
    for _ in 0..ROUNDS * 3 {
        let a = gen_valid(&mut r);
        assert!(diff(&a, &a).is_empty());
        let Some(b) = mutate(&a, &mut r) else { continue };
        let d = diff(&a, &b);
        assert_eq!(d.is_empty(), a == b, "{d:?}");
        if a != b {
            changed += 1;
        }
        let old = compile(&a, &full_instances(&a)).unwrap().admissions();
        let new = compile(&b, &full_instances(&b)).unwrap().admissions();
        if !new.is_subset(&old) {
            grew += 1;
            assert!(widens(&d), "the new topology admits more but no change is marked: {d:?}");
        }
    }
    assert!(changed > 200 && grew > 50, "the mutations do not exercise the property: {changed}/{grew}");
}
