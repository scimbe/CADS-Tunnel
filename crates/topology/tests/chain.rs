//! The signed chain: what a reader accepts, and for which named reason it refuses everything a
//! provider (or a stolen issuer key) could try. Every refusal here has a check behind it in
//! `genesis.rs`, `revision.rs` or `lease.rs`; removing the check makes its test fail.

mod support;
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_topology::canon::hash_bytes;
use ct_topology::compile::*;
use ct_topology::genesis::*;
use ct_topology::lease::*;
use ct_topology::model::*;
use ct_topology::revision::*;
use support::golden::{check, hex};
use support::*;

const NOW: u64 = 1_000_000;
const DAY: u64 = 86_400;

fn key(seed: u8) -> HybridSigningKey {
    HybridSigningKey::from_secret_bytes(&[seed; 64])
}

fn holder_of(s: &Slot) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[0] = s.node.as_str().bytes().next().unwrap();
    h[1] = s.index as u8;
    h[2] = 0xAA;
    h
}

struct World {
    genesis: Genesis,
    topology: Topology,
    inst: Instances,
    state: ChainState,
}

fn world() -> World {
    let genesis = Genesis { owner: key(1).public().clone(), nonce: [9; 32] };
    let topology = sample();
    let mut inst = Instances::new();
    inst.insert(n("api"), 2);
    let state = ChainState::new(genesis.clone());
    World { genesis, topology, inst, state }
}

fn deleg(w: &World, role: KeyRole, signer_seed: u8, subject_seed: u8, epoch: u64, not_after: u64) -> SignedDelegation {
    let body = Delegation { topology: w.genesis.id(), role, key: key(subject_seed).public().clone(), epoch, not_after };
    SignedDelegation::sign(&key(signer_seed), body, [3; 32])
}

fn records(t: &Topology, inst: &Instances) -> Vec<AdmissionRecord> {
    compile(t, inst).unwrap().admissions().into_iter().map(|a| AdmissionRecord { holder: holder_of(&a.member), admission: a, expires: NOW + 30 * DAY }).collect()
}

/// A revision under construction: starts valid for the next number, tests change one thing.
struct Draft {
    body: RevisionBody,
    admissions: Vec<AdmissionRecord>,
    repairs: Vec<SignedRepair>,
    delegation: SignedDelegation,
    signer: HybridSigningKey,
    topology_bytes: Vec<u8>,
}

fn draft(w: &World, st: &ChainState) -> Draft {
    let admissions = records(&w.topology, &w.inst);
    let topology_bytes = w.topology.encode();
    let delegation = deleg(w, KeyRole::Issuer, 1, 2, 1, NOW + 365 * DAY);
    let body = RevisionBody {
        topology: w.genesis.id(),
        epoch: 1,
        number: st.number + 1,
        prev: st.head,
        topology_hash: hash_bytes(&topology_bytes),
        admissions_hash: admissions_hash(&admissions),
        slices_root: [7; 32],
        revoked: vec![],
        issuer: key(2).public().fingerprint(),
        issued_at: NOW,
    };
    Draft { body, admissions, repairs: vec![], delegation, signer: key(2), topology_bytes }
}

impl Draft {
    /// Hash fields follow the content, as an honest issuer would write them.
    fn seal(mut self) -> Bundle {
        self.body.admissions_hash = admissions_hash(&self.admissions);
        self.body.topology_hash = hash_bytes(&self.topology_bytes);
        Bundle { revision: SignedRevision::sign(&self.signer, self.body, [5; 32]), delegation: self.delegation, admissions: self.admissions, repairs: self.repairs }
    }
}

fn first(w: &World) -> (Bundle, ChainState) {
    let b = draft(w, &w.state).seal();
    let st = accept(&w.state, &b, NOW).expect("the honest first revision is accepted");
    (b, st)
}

// ---------------------------------------------------------------- the honest path

#[test]
fn an_honest_chain_is_accepted_and_the_state_follows() {
    let w = world();
    let (b1, s1) = first(&w);
    assert_eq!((s1.number, s1.epoch), (1, 1));
    assert_eq!(s1.head, b1.revision.head_hash());
    assert_eq!(s1.holders.len(), 4, "api#0, api#1, db#0 and partner#0 hold a place");
    let b2 = draft(&w, &s1).seal();
    let s2 = accept(&s1, &b2, NOW + 10).unwrap();
    assert_eq!(s2.number, 2);
    assert_ne!(s2.head, s1.head);
    // The old state is not touched by accepting.
    assert_eq!(s1.number, 1);
    let t = check_content(&b2.revision.body, &w.topology.encode(), &w.inst, &b2.admissions).unwrap();
    assert_eq!(t, w.topology);
}

// ------------------------------------------- one manipulation each, with the reason it is refused

type Manipulation = (&'static str, fn(&World, &ChainState) -> Bundle, ChainError);

fn expect_refused(_w: &World, st: &ChainState, name: &str, b: &Bundle, want: &ChainError) {
    let got = accept(st, b, NOW).expect_err(&format!("{name}: a manipulated revision was accepted"));
    assert_eq!(&got, want, "{name}: refused for the wrong reason ({got})");
}

#[test]
fn manipulated_revisions_are_refused_for_their_reason() {
    let w = world();
    let (_, s1) = first(&w);
    let other = Genesis { owner: key(1).public().clone(), nonce: [10; 32] };

    let cases: Vec<Manipulation> = vec![
        ("delegation signed by somebody else than the owner", |w, s| {
            let mut d = draft(w, s);
            d.delegation = deleg(w, KeyRole::Issuer, 5, 2, 1, NOW + DAY);
            d.seal()
        }, ChainError::Delegation(DelegationError::NotSignedByOwner)),
        ("delegation for the lease role used as issuer", |w, s| {
            let mut d = draft(w, s);
            d.delegation = deleg(w, KeyRole::Lease, 1, 2, 1, NOW + DAY);
            d.seal()
        }, ChainError::Delegation(DelegationError::WrongRole)),
        ("delegation that has run out", |w, s| {
            let mut d = draft(w, s);
            d.delegation = deleg(w, KeyRole::Issuer, 1, 2, 1, NOW - 1);
            d.seal()
        }, ChainError::Delegation(DelegationError::Expired)),
        ("revision signed by a key the owner never delegated", |w, s| {
            let mut d = draft(w, s);
            d.signer = key(6);
            d.seal()
        }, ChainError::BadSignature),
        ("issuer fingerprint of another key", |w, s| {
            let mut d = draft(w, s);
            d.body.issuer = key(6).public().fingerprint();
            d.seal()
        }, ChainError::IssuerNotDelegate),
        ("body changed after signing (slices root swapped)", |w, s| {
            let mut b = draft(w, s).seal();
            b.revision.body.slices_root = [8; 32];
            b
        }, ChainError::BadSignature),
        ("body and hash changed after signing (extra admission, hash recomputed)", |w, s| {
            let mut b = draft(w, s).seal();
            b.admissions.pop();
            b.revision.body.admissions_hash = admissions_hash(&b.admissions);
            b
        }, ChainError::BadSignature),
        ("admission added without re-signing", |w, s| {
            let mut b = draft(w, s).seal();
            let mut extra = b.admissions[0].clone();
            extra.admission.member = Slot { node: n("partner"), index: 5 };
            b.admissions.push(extra);
            b
        }, ChainError::AdmissionsHashMismatch),
        ("admission removed without re-signing", |w, s| {
            let mut b = draft(w, s).seal();
            b.admissions.pop();
            b
        }, ChainError::AdmissionsHashMismatch),
        ("holder key of an admission swapped without re-signing", |w, s| {
            let mut b = draft(w, s).seal();
            b.admissions[0].holder = [0xEE; 32];
            b
        }, ChainError::AdmissionsHashMismatch),
        ("revision of another topology", |w, s| {
            let mut d = draft(w, s);
            d.body.topology = TopologyId([0x42; 32]);
            d.seal()
        }, ChainError::WrongTopology),
        ("epoch of the revision differs from its delegation", |w, s| {
            let mut d = draft(w, s);
            d.body.epoch = 2;
            d.seal()
        }, ChainError::EpochNotDelegation),
        ("replay of the revision already accepted", |w, _| {
            let st0 = ChainState::new(w.genesis.clone());
            draft(w, &st0).seal()
        }, ChainError::NumberNotNext { expected: 2, got: 1 }),
        ("a revision number skipped", |w, s| {
            let mut d = draft(w, s);
            d.body.number = s.number + 2;
            d.seal()
        }, ChainError::NumberNotNext { expected: 2, got: 3 }),
        ("a fork: right number, another predecessor", |w, s| {
            let mut d = draft(w, s);
            d.body.prev = [1; 32];
            d.seal()
        }, ChainError::PrevMismatch),
        ("dated far in the future", |w, s| {
            let mut d = draft(w, s);
            d.body.issued_at = NOW + 10 * DAY;
            d.seal()
        }, ChainError::FromFuture),
        ("one place with two holder keys", |w, s| {
            let mut d = draft(w, s);
            let mut dup = d.admissions[1].clone();
            dup.holder = [0x11; 32];
            // Same member on another channel with another key.
            dup.admission.channel.connection = n("other");
            d.admissions.push(dup);
            d.admissions.sort_by(|a, b| a.admission.cmp(&b.admission));
            d.seal()
        }, ChainError::HolderConflict(Slot { node: n("api"), index: 1 })),
    ];
    for (name, make, want) in &cases {
        let want = match (name, want) {
            // The conflicting member depends on the sort order; take whichever the check names.
            (&"one place with two holder keys", _) => {
                let b = make(&w, &s1);
                match accept(&s1, &b, NOW).unwrap_err() {
                    e @ ChainError::HolderConflict(_) => e,
                    other => panic!("{name}: {other}"),
                }
            }
            _ => want.clone(),
        };
        let b = make(&w, &s1);
        expect_refused(&w, &s1, name, &b, &want);
    }

    // A delegation of another topology (same owner key, other nonce).
    let mut d = draft(&w, &s1);
    d.delegation = SignedDelegation::sign(&key(1), Delegation { topology: other.id(), role: KeyRole::Issuer, key: key(2).public().clone(), epoch: 1, not_after: NOW + DAY }, [3; 32]);
    expect_refused(&w, &s1, "delegation of another topology", &d.seal(), &ChainError::Delegation(DelegationError::OtherTopology));
}

#[test]
fn an_older_epoch_cannot_speak_again() {
    let w = world();
    let (_, s1) = first(&w);
    // The owner moves to epoch 2 with a new issuer key.
    let mut d = draft(&w, &s1);
    d.delegation = deleg(&w, KeyRole::Issuer, 1, 3, 2, NOW + 365 * DAY);
    d.signer = key(3);
    d.body.epoch = 2;
    d.body.issuer = key(3).public().fingerprint();
    let s2 = accept(&s1, &d.seal(), NOW).unwrap();
    assert_eq!(s2.epoch, 2);
    // The old issuer (epoch 1, delegation still valid) signs the next revision.
    let b = draft(&w, &s2).seal();
    expect_refused(&w, &s2, "old epoch", &b, &ChainError::EpochRegressed { seen: 2, got: 1 });
}

#[test]
fn a_place_gets_another_holder_key_only_with_the_owners_repair() {
    let w = world();
    let (_, s1) = first(&w);
    let slot = Slot { node: n("db"), index: 0 };
    let old = holder_of(&slot);
    let new = [0xBB; 32];
    let swap = |d: &mut Draft| {
        for r in d.admissions.iter_mut().filter(|r| r.admission.member == slot) {
            r.holder = new;
        }
    };
    let repair_body = |number: u64, old_h: [u8; 32]| RepairBody { topology: w.genesis.id(), slot: slot.clone(), old_holder: old_h, new_holder: new, number };

    // The issuer alone cannot.
    let mut d = draft(&w, &s1);
    swap(&mut d);
    expect_refused(&w, &s1, "rebind without repair", &d.seal(), &ChainError::RebindWithoutRepair(slot.clone()));

    // A repair signed by the issuer instead of the owner.
    let mut d = draft(&w, &s1);
    swap(&mut d);
    d.repairs = vec![SignedRepair::sign(&key(2), repair_body(2, old), [4; 32])];
    expect_refused(&w, &s1, "repair signed by the issuer", &d.seal(), &ChainError::RepairInvalid(slot.clone()));

    // A repair for another revision number, and for another old key.
    for (num, old_h, name) in [(3, old, "repair for another revision"), (2, [0xCC; 32], "repair for another old key")] {
        let mut d = draft(&w, &s1);
        swap(&mut d);
        d.repairs = vec![SignedRepair::sign(&key(1), repair_body(num, old_h), [4; 32])];
        expect_refused(&w, &s1, name, &d.seal(), &ChainError::RepairInvalid(slot.clone()));
    }

    // A repair of another topology.
    let mut d = draft(&w, &s1);
    swap(&mut d);
    let mut body = repair_body(2, old);
    body.topology = TopologyId([1; 32]);
    d.repairs = vec![SignedRepair::sign(&key(1), body, [4; 32])];
    expect_refused(&w, &s1, "repair of another topology", &d.seal(), &ChainError::RepairInvalid(slot.clone()));

    // A repair nothing needs.
    let mut d = draft(&w, &s1);
    d.repairs = vec![SignedRepair::sign(&key(1), repair_body(2, old), [4; 32])];
    expect_refused(&w, &s1, "unused repair", &d.seal(), &ChainError::RepairUnused(slot.clone()));

    // The owner's repair is accepted, and the place keeps the new key afterwards.
    let mut d = draft(&w, &s1);
    swap(&mut d);
    d.repairs = vec![SignedRepair::sign(&key(1), repair_body(2, old), [4; 32])];
    let s2 = accept(&s1, &d.seal(), NOW).unwrap();
    assert_eq!(s2.holders[&slot], new);
    // Going back to the old key needs a repair as well, and the used repair cannot be replayed (the key stays, nothing needs it):
    let d = draft(&w, &s2);
    expect_refused(&w, &s2, "old key back without repair", &d.seal(), &ChainError::RebindWithoutRepair(slot.clone()));
    let mut d = draft(&w, &s2);
    swap(&mut d);
    d.repairs = vec![SignedRepair::sign(&key(1), repair_body(2, old), [4; 32])];
    expect_refused(&w, &s2, "repair replayed", &d.seal(), &ChainError::RepairUnused(slot.clone()));
}

#[test]
fn removing_a_machine_does_not_free_its_place_for_another_key() {
    let w = world();
    let (_, s1) = first(&w);
    let partner = Slot { node: n("partner"), index: 0 };
    // Revision 2 drops the partner.
    let mut d = draft(&w, &s1);
    d.admissions.retain(|r| r.admission.member != partner);
    let s2 = accept(&s1, &d.seal(), NOW).unwrap();
    assert!(s2.holders.contains_key(&partner), "the place is remembered");
    // Revision 3 admits the partner again with a key of the provider's choosing.
    let mut d = draft(&w, &s2);
    for r in d.admissions.iter_mut().filter(|r| r.admission.member == partner) {
        r.holder = [0xDD; 32];
    }
    expect_refused(&w, &s2, "re-admission under another key", &d.seal(), &ChainError::RebindWithoutRepair(partner.clone()));
    // With the old key it comes back.
    assert!(accept(&s2, &draft(&w, &s2).seal(), NOW).is_ok());
}

#[test]
fn revocations_only_grow() {
    let w = world();
    let (_, s1) = first(&w);
    let victim = holder_of(&Slot { node: n("partner"), index: 0 });
    // Revoking a key that is still admitted is refused.
    let mut d = draft(&w, &s1);
    d.body.revoked = vec![victim];
    expect_refused(&w, &s1, "revoked holder still admitted", &d.seal(), &ChainError::HolderRevoked(Slot { node: n("partner"), index: 0 }));
    // Revoke and drop the partner.
    let mut d = draft(&w, &s1);
    d.body.revoked = vec![victim];
    d.admissions.retain(|r| r.holder != victim);
    let s2 = accept(&s1, &d.seal(), NOW).unwrap();
    assert!(s2.revoked.contains(&victim));
    // The next revision forgets the revocation.
    let mut d = draft(&w, &s2);
    d.admissions.retain(|r| r.holder != victim);
    expect_refused(&w, &s2, "revocation dropped", &d.seal(), &ChainError::RevocationDropped);
    // Or admits the revoked key again.
    let mut d = draft(&w, &s2);
    d.body.revoked = vec![victim];
    expect_refused(&w, &s2, "revoked key admitted again", &d.seal(), &ChainError::HolderRevoked(Slot { node: n("partner"), index: 0 }));
}

// -------------------------------------------------------------- what the signed content says

#[test]
fn a_revision_cannot_give_more_than_the_topology_it_signs() {
    let w = world();
    let (b, _) = first(&w);
    let body = &b.revision.body;
    let bytes = w.topology.encode();

    // Bytes that are not the signed ones.
    let mut other = w.topology.clone();
    other.connections.insert(n("db-api"), pair("db", "api", &[]));
    assert_eq!(check_content(body, &other.encode(), &w.inst, &b.admissions), Err(ChainError::TopologyHashMismatch));
    let mut flipped = bytes.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert_eq!(check_content(body, &flipped, &w.inst, &b.admissions), Err(ChainError::TopologyHashMismatch));

    // A compromised issuer signs admissions the topology does not have: the reverse direction,
    // a member that is not in it, a role it does not grant.
    let honest = records(&w.topology, &w.inst);
    let reverse = {
        let mut r = honest[0].clone();
        r.admission.role = if r.admission.role == Role::Initiate { Role::Accept } else { Role::Initiate };
        r
    };
    let stranger = {
        let mut r = honest[0].clone();
        r.admission.member = Slot { node: n("api"), index: 9 };
        r
    };
    let other_channel = {
        let mut r = honest[0].clone();
        r.admission.channel.connection = n("db-api");
        r
    };
    for (name, extra) in [("reverse direction", reverse), ("unknown machine", stranger), ("connection that is not in the topology", other_channel)] {
        let mut list = honest.clone();
        list.push(extra.clone());
        let got = check_content(body, &bytes, &w.inst, &list).expect_err(name);
        assert!(matches!(got, ChainError::Widened(_)), "{name}: {got}");
        // And the narrower list is fine.
    }
    assert!(check_content(body, &bytes, &w.inst, &honest[..2]).is_ok(), "fewer admissions than the topology allows is not widening");

    // A topology with errors cannot be put in force even if the hash matches.
    let mut bad = w.topology.clone();
    bad.connections.insert(n("bad"), pair("api", "ghost", &[]));
    let mut body2 = body.clone();
    body2.topology_hash = bad.hash();
    assert!(matches!(check_content(&body2, &bad.encode(), &w.inst, &[]), Err(ChainError::TopologyInvalid(_))));
    // Bytes that are no topology at all.
    let mut body3 = body.clone();
    body3.topology_hash = hash_bytes(b"nonsense");
    assert!(matches!(check_content(&body3, b"nonsense", &w.inst, &[]), Err(ChainError::TopologyInvalid(_))));
}

// ------------------------------------------------------------------------------ the lease

fn lease_for(w: &World, st: &ChainState, seed: u8) -> (SignedLease, SignedDelegation) {
    let body = Lease { topology: w.genesis.id(), epoch: st.epoch, number: st.number, head: st.head, issued_at: NOW, valid_until: NOW + DAY };
    (SignedLease::sign(&key(seed), body, [6; 32]), deleg(w, KeyRole::Lease, 1, seed, st.epoch, NOW + 365 * DAY))
}

#[test]
fn a_lease_proves_the_head_for_a_time_and_nothing_more() {
    let w = world();
    let (_, s1) = first(&w);
    let (l, d) = lease_for(&w, &s1, 4);
    assert_eq!(verify_lease(&s1, &l, &d, NOW + 10), Ok(NOW + DAY));
    assert_eq!(verify_lease(&s1, &l, &d, NOW + DAY), Err(LeaseError::Expired));
    assert_eq!(verify_lease(&s1, &l, &d, NOW - 1000), Err(LeaseError::FromFuture));

    // The provider cannot lengthen it.
    let mut longer = l.clone();
    longer.body.valid_until += 30 * DAY;
    assert_eq!(verify_lease(&s1, &longer, &d, NOW + DAY + 5), Err(LeaseError::BadSignature));
    // And a signer cannot write more than seven days.
    let body = Lease { valid_until: NOW + 8 * DAY, ..l.body.clone() };
    let too_long = SignedLease::sign(&key(4), body, [6; 32]);
    assert_eq!(verify_lease(&s1, &too_long, &d, NOW), Err(LeaseError::BadPeriod));
    let body = Lease { valid_until: NOW, ..l.body.clone() };
    assert_eq!(verify_lease(&s1, &SignedLease::sign(&key(4), body, [6; 32]), &d, NOW), Err(LeaseError::BadPeriod));

    // A proof for the old head is of no use once there is a newer one.
    let s2 = accept(&s1, &draft(&w, &s1).seal(), NOW).unwrap();
    assert_eq!(verify_lease(&s2, &l, &d, NOW + 10), Err(LeaseError::NotTheHead));
    let mut forked = l.clone();
    forked.body.head = [2; 32];
    let forked = SignedLease::sign(&key(4), forked.body, [6; 32]);
    assert_eq!(verify_lease(&s1, &forked, &d, NOW + 10), Err(LeaseError::NotTheHead));

    // Signed by a key that holds the issuer role, not the lease role.
    let issuer_deleg = deleg(&w, KeyRole::Issuer, 1, 4, 1, NOW + DAY);
    assert_eq!(verify_lease(&s1, &l, &issuer_deleg, NOW + 10), Err(LeaseError::Delegation(DelegationError::WrongRole)));
    // Signed by a key the owner did not delegate.
    let stranger = SignedLease::sign(&key(8), l.body.clone(), [6; 32]);
    assert_eq!(verify_lease(&s1, &stranger, &d, NOW + 10), Err(LeaseError::BadSignature));
    // Another topology, another epoch.
    let mut b = l.body.clone();
    b.topology = TopologyId([3; 32]);
    assert_eq!(verify_lease(&s1, &SignedLease::sign(&key(4), b, [6; 32]), &d, NOW + 10), Err(LeaseError::WrongTopology));
    let mut b = l.body.clone();
    b.epoch = 0;
    assert_eq!(verify_lease(&s1, &SignedLease::sign(&key(4), b, [6; 32]), &d, NOW + 10), Err(LeaseError::EpochNotCurrent));
    let old_epoch_deleg = deleg(&w, KeyRole::Lease, 1, 4, 0, NOW + DAY);
    assert_eq!(verify_lease(&s1, &l, &old_epoch_deleg, NOW + 10), Err(LeaseError::EpochNotCurrent));
}

// ------------------------------------------------------------ strict decoders and the fuzz

#[test]
fn genesis_ids_differ_with_every_input() {
    let g = Genesis { owner: key(1).public().clone(), nonce: [9; 32] };
    assert_eq!(Genesis::decode(&g.encode()).unwrap(), g);
    let mut g2 = g.clone();
    g2.nonce[0] ^= 1;
    assert_ne!(g.id(), g2.id());
    assert_ne!(g.id(), Genesis { owner: key(2).public().clone(), nonce: [9; 32] }.id());
    let mut bytes = g.encode();
    bytes.push(0);
    assert!(Genesis::decode(&bytes).is_err());
    assert!(Genesis::decode(&g.encode()[..10]).is_err());
}

fn fuzz_bytes(seed: u64, valid: &[u8], decode: impl Fn(&[u8]) -> Option<Vec<u8>>, rounds: usize) {
    let mut r = Rng(seed);
    let mut accepted = 0;
    for _ in 0..rounds {
        let mut v = valid.to_vec();
        for _ in 0..1 + r.below(3) {
            match r.below(4) {
                0 => {
                    let i = r.below(v.len());
                    v[i] ^= 1 << r.below(8);
                }
                1 => v.truncate(r.below(v.len() + 1)),
                2 => {
                    let i = r.below(v.len() + 1);
                    v.insert(i, r.next() as u8);
                }
                _ if v.len() > 8 => {
                    let i = r.below(v.len() - 4);
                    v.splice(i..i + 4, 0xffff_ffffu32.to_le_bytes());
                }
                _ => {}
            }
            if v.is_empty() {
                break;
            }
        }
        if let Some(again) = decode(&v) {
            accepted += 1;
            assert_eq!(again, v, "a decoder accepted bytes it would not write itself");
        }
    }
    assert!(accepted > 0, "no mutated input was accepted; the fuzz test checks too little");
}

#[test]
fn fuzz_the_decoders_of_the_signed_objects() {
    let w = world();
    let (b1, s1) = first(&w);
    let (l, d) = lease_for(&w, &s1, 4);
    let g = w.genesis.encode();
    fuzz_bytes(1, &g, |x| Genesis::decode(x).ok().map(|v| v.encode()), 3000);
    fuzz_bytes(2, &d.encode(), |x| SignedDelegation::decode(x).ok().map(|v| v.encode()), 1500);
    fuzz_bytes(3, &l.encode(), |x| SignedLease::decode(x).ok().map(|v| v.encode()), 1500);
    fuzz_bytes(4, &b1.revision.encode(), |x| SignedRevision::decode(x).ok().map(|v| v.encode()), 1500);
    fuzz_bytes(5, &encode_admissions(&b1.admissions), |x| decode_admissions(x).ok().map(|v| encode_admissions(&v)), 3000);
    // A bundle with a repair, so the repair reader is exercised too.
    let slot = Slot { node: n("db"), index: 0 };
    let rep = SignedRepair::sign(&key(1), RepairBody { topology: w.genesis.id(), slot, old_holder: [1; 32], new_holder: [2; 32], number: 2 }, [4; 32]);
    let mut bundle = b1.clone();
    bundle.repairs = vec![rep];
    fuzz_bytes(6, &bundle.encode(), |x| Bundle::decode(x).ok().map(|v| v.encode()), 1500);
    assert_eq!(Bundle::decode(&bundle.encode()).unwrap(), bundle);
}

#[test]
fn every_proper_prefix_of_a_bundle_is_refused_and_a_forged_count_does_not_loop() {
    let w = world();
    let (b1, _) = first(&w);
    let bytes = b1.encode();
    for cut in (0..bytes.len()).step_by(37) {
        assert!(Bundle::decode(&bytes[..cut]).is_err());
    }
    let mut forged = encode_admissions(&b1.admissions);
    forged[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(decode_admissions(&forged).unwrap_err().reason, "more elements than allowed");
    // Admissions out of order are not one canonical encoding.
    let mut swapped = b1.admissions.clone();
    swapped.swap(0, 1);
    let e = decode_admissions(&encode_admissions(&swapped)).unwrap_err();
    assert!(e.reason.contains("strictly increasing"), "{e}");
}

#[test]
fn golden_hashes_of_the_signed_objects() {
    let w = world();
    let (b1, s1) = first(&w);
    let (l, d) = lease_for(&w, &s1, 4);
    let sha = |b: &[u8]| hex(&hash_bytes(b));
    let out = format!(
        "genesis-id {}\ndelegation {}\nrevision {}\nhead {}\nadmissions-hash {}\nlease {}\nbundle {}\n",
        hex(&w.genesis.id().0),
        sha(&d.encode()),
        sha(&b1.revision.encode()),
        hex(&b1.revision.head_hash()),
        hex(&b1.revision.body.admissions_hash),
        sha(&l.encode()),
        sha(&b1.encode()),
    );
    check("chain.hashes.txt", &out);
}
