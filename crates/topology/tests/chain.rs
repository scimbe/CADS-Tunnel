//! The signed chain: what a reader accepts, and for which named reason it refuses everything a
//! provider (or a stolen issuer key) could try. Every refusal here has a check behind it in
//! `genesis.rs`, `revision.rs` or `lease.rs`; removing the check makes its test fail.

mod support;
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_topology::canon::hash_bytes;
use ct_topology::codec::Meta;
use ct_topology::compile::*;
use ct_topology::genesis::*;
use ct_topology::lease::*;
use ct_topology::model::*;
use ct_topology::revision::*;
use support::golden::{check, hex};
use support::*;

const NOW: u64 = 1_000_000;
const DAY: u64 = 86_400;
const SECRET: [u8; 32] = [0x5E; 32];

fn key(seed: u8) -> HybridSigningKey {
    HybridSigningKey::from_secret_bytes(&[seed; 64])
}

fn sref(w: &World, s: &Slot) -> Ref {
    slot_ref(&w.genesis.id(), &SECRET, s)
}

fn slot(node: &str, index: u16) -> Slot {
    Slot { node: n(node), index }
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
    let genesis = Genesis::new(key(1).public().clone(), [9; 32]);
    let topology = sample();
    let mut inst = Instances::new();
    inst.insert(n("api"), 2);
    let state = ChainState::start(genesis.id(), &genesis.encode()).unwrap();
    World { genesis, topology, inst, state }
}

fn deleg(w: &World, role: KeyRole, signer_seed: u8, subject_seed: u8, epoch: u64, not_after: u64) -> SignedDelegation {
    let body = Delegation { meta: Meta::default(), topology: w.genesis.id(), role, key: key(subject_seed).public().clone(), epoch, not_after };
    SignedDelegation::sign(&key(signer_seed), body, [3; 32])
}

fn records(w: &World) -> Vec<AdmissionRecord> {
    records_for(&compile(&w.topology, &w.inst).unwrap(), &w.genesis.id(), &SECRET, holder_of, NOW + 30 * DAY)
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
    let admissions = records(w);
    let topology_bytes = w.topology.encode();
    let delegation = deleg(w, KeyRole::Issuer, 1, 2, 1, NOW + 365 * DAY);
    let body = RevisionBody {
        meta: Meta::default(),
        topology: w.genesis.id(),
        epoch: 1,
        number: st.number() + 1,
        prev: *st.head(),
        topology_hash: hash_bytes(&topology_bytes),
        admissions_hash: admissions_hash(&admissions),
        slices_root: [7; 32],
        providers_hash: [0; 32],
        lease_secs: DEFAULT_LEASE_SECS,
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
    assert_eq!((s1.number(), s1.epoch()), (1, 1));
    assert_eq!(*s1.head(), b1.revision.head_hash());
    assert_eq!(s1.holders().len(), 4, "api#0, api#1, db#0 and partner#0 hold a place");
    let b2 = draft(&w, &s1).seal();
    let s2 = accept(&s1, &b2, NOW + 10).unwrap();
    assert_eq!(s2.number(), 2);
    assert_ne!(s2.head(), s1.head());
    // The old state is not touched by accepting.
    assert_eq!(s1.number(), 1);
    let t = check_content(&b2.revision.body, &w.topology.encode(), &w.inst, &b2.admissions, &SECRET).unwrap();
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
    let other = Genesis::new(key(1).public().clone(), [10; 32]);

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
            extra.member = sref(w, &slot("partner", 5));
            extra.channel = [0xAB; 32];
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
            let st0 = ChainState::start(w.genesis.id(), &w.genesis.encode()).unwrap();
            draft(w, &st0).seal()
        }, ChainError::NumberNotNext { expected: 2, got: 1 }),
        ("a revision number skipped", |w, s| {
            let mut d = draft(w, s);
            d.body.number = s.number() + 2;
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
            dup.channel = [0x99; 32];
            d.admissions.push(dup);
            d.admissions.sort_by_key(|r| (r.channel, r.member, r.role == Role::Accept));
            d.seal()
        }, ChainError::HolderConflict([0; 32])),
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
    d.delegation = SignedDelegation::sign(&key(1), Delegation { meta: Meta::default(), topology: other.id(), role: KeyRole::Issuer, key: key(2).public().clone(), epoch: 1, not_after: NOW + DAY }, [3; 32]);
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
    assert_eq!(s2.epoch(), 2);
    // The old issuer (epoch 1, delegation still valid) signs the next revision.
    let b = draft(&w, &s2).seal();
    expect_refused(&w, &s2, "old epoch", &b, &ChainError::EpochRegressed { seen: 2, got: 1 });
}

#[test]
fn a_place_gets_another_holder_key_only_with_the_owners_repair() {
    let w = world();
    let (_, s1) = first(&w);
    let db = slot("db", 0);
    let sr = sref(&w, &db);
    let old = holder_of(&db);
    let new = [0xBB; 32];
    let swap = |d: &mut Draft| {
        for r in d.admissions.iter_mut().filter(|r| r.member == sr) {
            r.holder = new;
        }
    };
    let repair_body = |number: u64, old_h: [u8; 32]| RepairBody { meta: Meta::default(), topology: w.genesis.id(), slot: sr, old_holder: old_h, new_holder: new, number };

    // The issuer alone cannot.
    let mut d = draft(&w, &s1);
    swap(&mut d);
    expect_refused(&w, &s1, "rebind without repair", &d.seal(), &ChainError::RebindWithoutRepair(sr));

    // A repair signed by the issuer instead of the owner.
    let mut d = draft(&w, &s1);
    swap(&mut d);
    d.repairs = vec![SignedRepair::sign(&key(2), repair_body(2, old), [4; 32])];
    expect_refused(&w, &s1, "repair signed by the issuer", &d.seal(), &ChainError::RepairInvalid(sr));

    // A repair for another revision number, and for another old key.
    for (num, old_h, name) in [(3, old, "repair for another revision"), (2, [0xCC; 32], "repair for another old key")] {
        let mut d = draft(&w, &s1);
        swap(&mut d);
        d.repairs = vec![SignedRepair::sign(&key(1), repair_body(num, old_h), [4; 32])];
        expect_refused(&w, &s1, name, &d.seal(), &ChainError::RepairInvalid(sr));
    }

    // A repair of another topology.
    let mut d = draft(&w, &s1);
    swap(&mut d);
    let mut body = repair_body(2, old);
    body.topology = TopologyId([1; 32]);
    d.repairs = vec![SignedRepair::sign(&key(1), body, [4; 32])];
    expect_refused(&w, &s1, "repair of another topology", &d.seal(), &ChainError::RepairInvalid(sr));

    // A repair for another new key than the one admitted.
    let mut d = draft(&w, &s1);
    swap(&mut d);
    let mut body = repair_body(2, old);
    body.new_holder = [0x77; 32];
    d.repairs = vec![SignedRepair::sign(&key(1), body, [4; 32])];
    expect_refused(&w, &s1, "repair for another new key", &d.seal(), &ChainError::RepairInvalid(sr));

    // A repair nothing needs.
    let mut d = draft(&w, &s1);
    d.repairs = vec![SignedRepair::sign(&key(1), repair_body(2, old), [4; 32])];
    expect_refused(&w, &s1, "unused repair", &d.seal(), &ChainError::RepairUnused(sr));

    // The owner's repair, but the revision does not list the replaced key as revoked.
    let mut d = draft(&w, &s1);
    swap(&mut d);
    d.repairs = vec![SignedRepair::sign(&key(1), repair_body(2, old), [4; 32])];
    expect_refused(&w, &s1, "repair without revoking the old key", &d.seal(), &ChainError::RepairKeyNotRevoked(sr));

    // The owner's repair is accepted, and the place keeps the new key afterwards.
    let mut d = draft(&w, &s1);
    swap(&mut d);
    d.body.revoked = vec![old];
    d.repairs = vec![SignedRepair::sign(&key(1), repair_body(2, old), [4; 32])];
    let s2 = accept(&s1, &d.seal(), NOW).unwrap();
    assert_eq!(s2.holders()[&sr], new);
    assert!(s2.revoked().contains(&old), "the replaced key is revoked for good");
    // Going back to the old key is refused: it is revoked, and no repair can undo that.
    let mut d = draft(&w, &s2);
    d.body.revoked = vec![old];
    expect_refused(&w, &s2, "old key back", &d.seal(), &ChainError::HolderRevoked(sr));
    // Even with the owner's repair back to it.
    let mut d = draft(&w, &s2);
    d.body.revoked = vec![old];
    let back = RepairBody { meta: Meta::default(), topology: w.genesis.id(), slot: sr, old_holder: new, new_holder: old, number: 3 };
    d.repairs = vec![SignedRepair::sign(&key(1), back, [4; 32])];
    expect_refused(&w, &s2, "repair back to the revoked key", &d.seal(), &ChainError::HolderRevoked(sr));
    // A used repair cannot be replayed (the key stays, nothing needs it).
    let mut d = draft(&w, &s2);
    swap(&mut d);
    d.body.revoked = vec![old];
    d.repairs = vec![SignedRepair::sign(&key(1), repair_body(2, old), [4; 32])];
    expect_refused(&w, &s2, "repair replayed", &d.seal(), &ChainError::RepairUnused(sr));
}

#[test]
fn removing_a_machine_does_not_free_its_place_for_another_key() {
    let w = world();
    let (_, s1) = first(&w);
    let partner = sref(&w, &slot("partner", 0));
    // Revision 2 drops the partner.
    let mut d = draft(&w, &s1);
    d.admissions.retain(|r| r.member != partner);
    let s2 = accept(&s1, &d.seal(), NOW).unwrap();
    assert!(s2.holders().contains_key(&partner), "the place is remembered");
    // Revision 3 admits the partner again with a key of the provider's choosing.
    let mut d = draft(&w, &s2);
    for r in d.admissions.iter_mut().filter(|r| r.member == partner) {
        r.holder = [0xDD; 32];
    }
    expect_refused(&w, &s2, "re-admission under another key", &d.seal(), &ChainError::RebindWithoutRepair(partner));
    // With the old key it comes back.
    assert!(accept(&s2, &draft(&w, &s2).seal(), NOW).is_ok());
}

#[test]
fn revocations_only_grow() {
    let w = world();
    let (_, s1) = first(&w);
    let victim = holder_of(&slot("partner", 0));
    let partner = sref(&w, &slot("partner", 0));
    // Revoking a key that is still admitted is refused.
    let mut d = draft(&w, &s1);
    d.body.revoked = vec![victim];
    expect_refused(&w, &s1, "revoked holder still admitted", &d.seal(), &ChainError::HolderRevoked(partner));
    // Revoke and drop the partner.
    let mut d = draft(&w, &s1);
    d.body.revoked = vec![victim];
    d.admissions.retain(|r| r.holder != victim);
    let s2 = accept(&s1, &d.seal(), NOW).unwrap();
    assert!(s2.revoked().contains(&victim));
    // The next revision forgets the revocation.
    let mut d = draft(&w, &s2);
    d.admissions.retain(|r| r.holder != victim);
    expect_refused(&w, &s2, "revocation dropped", &d.seal(), &ChainError::RevocationDropped);
    // Or admits the revoked key again.
    let mut d = draft(&w, &s2);
    d.body.revoked = vec![victim];
    expect_refused(&w, &s2, "revoked key admitted again", &d.seal(), &ChainError::HolderRevoked(partner));
}

// -------------------------------------------------------------- what the signed content says

#[test]
fn a_revision_cannot_give_more_than_the_topology_it_signs() {
    let w = world();
    let (b, _) = first(&w);
    let body = &b.revision.body;
    let bytes = w.topology.encode();
    let id = w.genesis.id();
    // The same revision body, committing to another admission list (as an issuer would sign it).
    let with = |list: &[AdmissionRecord]| RevisionBody { admissions_hash: admissions_hash(list), ..body.clone() };

    assert!(check_content(body, &bytes, &w.inst, &b.admissions, &SECRET).is_ok());

    // A list that is not the one the revision commits to.
    let mut shorter = b.admissions.clone();
    shorter.pop();
    assert_eq!(check_content(body, &bytes, &w.inst, &shorter, &SECRET), Err(ChainError::AdmissionsHashMismatch));

    // Bytes that are not the signed ones.
    let mut other = w.topology.clone();
    other.connections.insert(n("db-api"), pair("db", "api", &[]));
    assert_eq!(check_content(body, &other.encode(), &w.inst, &b.admissions, &SECRET), Err(ChainError::TopologyHashMismatch));
    let mut flipped = bytes.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert_eq!(check_content(body, &flipped, &w.inst, &b.admissions, &SECRET), Err(ChainError::TopologyHashMismatch));

    // A compromised issuer signs admissions the topology does not have: the reverse direction,
    // a place that is not in it, a channel that is not in it.
    let honest = records(&w);
    let reverse = {
        let mut r = honest[0].clone();
        r.role = if r.role == Role::Initiate { Role::Accept } else { Role::Initiate };
        r
    };
    let stranger = {
        let mut r = honest[0].clone();
        r.member = slot_ref(&id, &SECRET, &slot("api", 9));
        r
    };
    let other_channel = {
        let mut r = honest[0].clone();
        r.channel = channel_ref(&id, &SECRET, &ChannelKey { connection: n("db-api"), acceptor: slot("api", 0), initiator: Some(slot("db", 0)) });
        r
    };
    let unknown_secret = {
        // Refs made with another naming secret are not the topology's refs.
        let mut r = honest[0].clone();
        r.channel = channel_ref(&id, &[1; 32], &compile(&w.topology, &w.inst).unwrap().channels[0].key);
        r
    };
    for (name, extra, names_connection) in [("reverse direction", reverse, true), ("unknown place", stranger, true), ("connection that is not in the topology", other_channel, false), ("refs under another secret", unknown_secret, false)] {
        let mut list = honest.clone();
        list.push(extra);
        list.sort_by_key(|r| (r.channel, r.member, r.role == Role::Accept));
        let got = check_content(&with(&list), &bytes, &w.inst, &list, &SECRET).expect_err(name);
        match got {
            ChainError::Widened { connection, .. } => assert_eq!(connection.is_some(), names_connection, "{name}"),
            other => panic!("{name}: {other}"),
        }
    }
    let fewer = &honest[..2];
    assert!(check_content(&with(fewer), &bytes, &w.inst, fewer, &SECRET).is_ok(), "fewer admissions than the topology allows is not widening");

    // A topology with errors cannot be put in force even if the hash matches.
    let mut bad = w.topology.clone();
    bad.connections.insert(n("bad"), pair("api", "ghost", &[]));
    let mut body2 = with(&[]);
    body2.topology_hash = bad.hash();
    assert!(matches!(check_content(&body2, &bad.encode(), &w.inst, &[], &SECRET), Err(ChainError::TopologyInvalid(_))));
    // Bytes that are no topology at all.
    let mut body3 = with(&[]);
    body3.topology_hash = hash_bytes(b"nonsense");
    assert!(matches!(check_content(&body3, b"nonsense", &w.inst, &[], &SECRET), Err(ChainError::TopologyInvalid(_))));
}

#[test]
fn what_the_provider_reads_holds_no_names() {
    let w = world();
    let (b, _) = first(&w);
    // The topology is called "lab"; nodes api, db, partner; connections api-db, partner-db;
    // service postgres; labels backend. None of it may be in what the provider stores.
    let wire = b.encode();
    for word in ["lab", "api", "db", "partner", "postgres", "backend", "127.0.0.1"] {
        assert!(!wire.windows(word.len()).any(|x| x == word.as_bytes()), "bundle bytes contain {word:?}");
    }
    // Different secret, different refs: the provider cannot compute them from the names.
    let other = records_for(&compile(&w.topology, &w.inst).unwrap(), &w.genesis.id(), &[0x11; 32], holder_of, NOW);
    assert!(other.iter().zip(&b.admissions).all(|(x, y)| x.channel != y.channel && x.member != y.member));
}

// ------------------------------------------------------------------------------ the lease

fn vl(st: &ChainState, l: &SignedLease, d: &SignedDelegation, now: u64) -> Result<u64, LeaseError> {
    verify_lease(st, l, d, None, now).map(|v| v.until)
}

fn lease_for(w: &World, st: &ChainState, seed: u8) -> (SignedLease, SignedDelegation) {
    let body = Lease { meta: Meta::default(), topology: w.genesis.id(), epoch: st.epoch(), number: st.number(), head: *st.head(), issued_at: NOW, valid_until: NOW + DAY };
    (SignedLease::sign(&key(seed), body, [6; 32]), deleg(w, KeyRole::Lease, 1, seed, st.epoch(), NOW + 365 * DAY))
}

#[test]
fn a_lease_proves_the_head_for_a_time_and_nothing_more() {
    let w = world();
    let (_, s1) = first(&w);
    let (l, d) = lease_for(&w, &s1, 4);
    assert_eq!(vl(&s1, &l, &d, NOW + 10), Ok(NOW + DAY));
    assert_eq!(vl(&s1, &l, &d, NOW + DAY), Err(LeaseError::Expired));
    let ahead = SignedLease::sign(&key(4), Lease { issued_at: NOW + DAY, valid_until: NOW + 2 * DAY, ..l.body.clone() }, [6; 32]);
    assert_eq!(vl(&s1, &ahead, &d, NOW + 10), Err(LeaseError::FromFuture));

    // The provider cannot lengthen it.
    let mut longer = l.clone();
    longer.body.valid_until += 30 * DAY;
    assert_eq!(vl(&s1, &longer, &d, NOW + DAY + 5), Err(LeaseError::BadSignature));
    // And a signer cannot write more than seven days.
    let body = Lease { valid_until: NOW + 8 * DAY, ..l.body.clone() };
    let too_long = SignedLease::sign(&key(4), body, [6; 32]);
    assert_eq!(vl(&s1, &too_long, &d, NOW), Err(LeaseError::BadPeriod));
    let body = Lease { valid_until: NOW, ..l.body.clone() };
    assert_eq!(vl(&s1, &SignedLease::sign(&key(4), body, [6; 32]), &d, NOW), Err(LeaseError::BadPeriod));

    // A proof for the old head is of no use once there is a newer one.
    let s2 = accept(&s1, &draft(&w, &s1).seal(), NOW).unwrap();
    assert_eq!(vl(&s2, &l, &d, NOW + 10), Err(LeaseError::NotTheHead));
    let renumbered = SignedLease::sign(&key(4), Lease { number: 5, ..l.body.clone() }, [6; 32]);
    assert_eq!(vl(&s1, &renumbered, &d, NOW + 10), Err(LeaseError::NotTheHead));
    let mut forked = l.clone();
    forked.body.head = [2; 32];
    let forked = SignedLease::sign(&key(4), forked.body, [6; 32]);
    assert_eq!(vl(&s1, &forked, &d, NOW + 10), Err(LeaseError::NotTheHead));

    // Signed by a key that holds the issuer role, not the lease role.
    let issuer_deleg = deleg(&w, KeyRole::Issuer, 1, 4, 1, NOW + DAY);
    assert_eq!(vl(&s1, &l, &issuer_deleg, NOW + 10), Err(LeaseError::Delegation(DelegationError::WrongRole)));
    // Signed by a key the owner did not delegate.
    let stranger = SignedLease::sign(&key(8), l.body.clone(), [6; 32]);
    assert_eq!(vl(&s1, &stranger, &d, NOW + 10), Err(LeaseError::BadSignature));
    // Another topology, another epoch.
    let mut b = l.body.clone();
    b.topology = TopologyId([3; 32]);
    assert_eq!(vl(&s1, &SignedLease::sign(&key(4), b, [6; 32]), &d, NOW + 10), Err(LeaseError::WrongTopology));
    let mut b = l.body.clone();
    b.epoch = 0;
    assert_eq!(vl(&s1, &SignedLease::sign(&key(4), b, [6; 32]), &d, NOW + 10), Err(LeaseError::EpochNotCurrent));
    let old_epoch_deleg = deleg(&w, KeyRole::Lease, 1, 4, 0, NOW + DAY);
    assert_eq!(vl(&s1, &l, &old_epoch_deleg, NOW + 10), Err(LeaseError::EpochNotCurrent));
}

// ------------------------------------------------------------ strict decoders and the fuzz

#[test]
fn genesis_ids_differ_with_every_input() {
    let g = Genesis::new(key(1).public().clone(), [9; 32]);
    assert_eq!(Genesis::decode(&g.encode()).unwrap(), g);
    let mut g2 = g.clone();
    g2.nonce[0] ^= 1;
    assert_ne!(g.id(), g2.id());
    assert_ne!(g.id(), Genesis::new(key(2).public().clone(), [9; 32]).id());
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
    let rep = SignedRepair::sign(&key(1), RepairBody { meta: Meta::default(), topology: w.genesis.id(), slot: [3; 32], old_holder: [1; 32], new_holder: [2; 32], number: 2 }, [4; 32]);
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
    let cp = checkpoint_with(&w, 1, 2, &s1, s1.snapshot(), NOW);
    let sha = |b: &[u8]| hex(&hash_bytes(b));
    let out = format!(
        "genesis-id {}\ndelegation {}\nrevision {}\nhead {}\nadmissions-hash {}\nlease {}\nbundle {}\ncheckpoint {}\ncheckpoint-state {}\nposition {}\n",
        hex(&w.genesis.id().0),
        sha(&d.encode()),
        sha(&b1.revision.encode()),
        hex(&b1.revision.head_hash()),
        hex(&b1.revision.body.admissions_hash),
        sha(&l.encode()),
        sha(&b1.encode()),
        sha(&cp.encode()),
        hex(&s1.snapshot().hash()),
        sha(&s1.position().encode()),
    );
    check("chain.hashes.txt", &out);
}

// ================================================================== hardening (review of 2026-12-23)

fn checkpoint_with(w: &World, owner_seed: u8, epoch: u64, at: &ChainState, snap: CheckpointState, issued_at: u64) -> CheckpointBundle {
    let body = CheckpointBody {
        meta: Meta::default(),
        topology: w.genesis.id(),
        epoch,
        number: at.number(),
        head: *at.head(),
        state_hash: snap.hash(),
        lease_secs: at.lease_secs(),
        current_until: NOW + 365 * DAY,
        issued_at,
    };
    CheckpointBundle { checkpoint: SignedCheckpoint::sign(&key(owner_seed), body, [8; 32]), state: snap }
}

/// A draft signed by a second issuer key (3) under epoch 2: what the owner sets up after a theft.
fn under_epoch_2(w: &World, st: &ChainState) -> Draft {
    let mut d = draft(w, st);
    d.delegation = deleg(w, KeyRole::Issuer, 1, 3, 2, NOW + 365 * DAY);
    d.signer = key(3);
    d.body.epoch = 2;
    d.body.issuer = key(3).public().fingerprint();
    d
}

// ------------------------------------------------------------------------ first contact

#[test]
fn a_reader_starts_only_from_the_id_it_expects() {
    let w = world();
    let bytes = w.genesis.encode();
    assert!(ChainState::start(w.genesis.id(), &bytes).is_ok());
    // The provider hands over the genesis of another topology (same owner, other nonce).
    let other = Genesis::new(key(1).public().clone(), [77; 32]);
    assert_eq!(ChainState::start(w.genesis.id(), &other.encode()).unwrap_err(), StartError::NotTheExpectedTopology);
    // Or one of an attacker's own.
    let evil = Genesis::new(key(9).public().clone(), [9; 32]);
    assert_eq!(ChainState::start(w.genesis.id(), &evil.encode()).unwrap_err(), StartError::NotTheExpectedTopology);
    // Or bytes that are no genesis.
    assert!(matches!(ChainState::start(w.genesis.id(), &bytes[..20]), Err(StartError::Genesis(_))));
}

// -------------------------------------------------------------- the owner's checkpoint

#[test]
fn a_checkpoint_of_the_owner_ends_a_branch_a_stolen_key_started() {
    let w = world();
    let (_, s1) = first(&w);
    let intruder = [0xAB; 32];
    let honest = records(&w);

    // The stolen issuer key signs revision 2 with a place of the thief's own; the keeper, which
    // still holds the same key, signs the honest revision 2. Readers split.
    let mut stolen = draft(&w, &s1);
    stolen.admissions.push(AdmissionRecord { channel: honest[0].channel, member: intruder, role: Role::Initiate, holder: [0xEE; 32], expires: NOW + DAY });
    stolen.admissions.sort_by_key(|r| (r.channel, r.member, r.role == Role::Accept));
    let stolen = stolen.seal();
    let honest_b = draft(&w, &s1).seal();
    let reader_a = accept(&s1, &stolen, NOW + 1).unwrap();
    let reader_b = accept(&s1, &honest_b, NOW + 1).unwrap();
    assert_ne!(reader_a.head(), reader_b.head());
    assert!(reader_a.holders().contains_key(&intruder), "the thief's place is in");
    assert_eq!(compare(&reader_a.position(), &reader_b.position()), Relation::Diverged);

    // The owner delegates a new issuer key under epoch 2 and signs a checkpoint at revision 1.
    let cp = checkpoint_with(&w, 1, 2, &s1, s1.snapshot(), NOW + 5);
    let next = under_epoch_2(&w, &s1).seal();
    // Without the checkpoint neither branch can take the owner's revision 2.
    assert!(accept(&reader_a, &next, NOW + 10).is_err());
    assert!(accept(&reader_b, &next, NOW + 10).is_err());

    let fresh = ChainState::start(w.genesis.id(), &w.genesis.encode()).unwrap();
    let mut finals = Vec::new();
    for r in [&reader_a, &reader_b, &fresh] {
        let at_cp = apply_checkpoint(r, &cp, NOW + 6).expect("the checkpoint is taken");
        assert_eq!((at_cp.epoch(), at_cp.number()), (2, 1));
        assert_eq!(at_cp.head(), s1.head());
        finals.push(accept(&at_cp, &next, NOW + 10).expect("the owner's line goes on"));
    }
    assert_eq!(finals[0], finals[1]);
    assert_eq!(finals[1], finals[2], "three readers, one state");
    assert!(!finals[0].holders().contains_key(&intruder), "what the stolen key widened is gone");

    // The stolen key's epoch is out for everybody who took the checkpoint.
    let again = draft(&w, &finals[0]).seal();
    expect_refused(&w, &finals[0], "stolen key after the checkpoint", &again, &ChainError::EpochRegressed { seen: 2, got: 1 });
}

#[test]
fn a_checkpoint_is_taken_only_when_it_is_the_owners_and_newer() {
    let w = world();
    let (_, s1) = first(&w);
    let cp2 = checkpoint_with(&w, 1, 2, &s1, s1.snapshot(), NOW + 5);
    let at2 = apply_checkpoint(&s1, &cp2, NOW + 6).unwrap();

    // Replayed by the provider, the same one again, and an older one: none puts a reader back.
    assert_eq!(apply_checkpoint(&at2, &cp2, NOW + 7).unwrap_err(), ChainError::CheckpointNotNewer { have: 2, got: 2 });
    let old = checkpoint_with(&w, 1, 1, &s1, s1.snapshot(), NOW + 5);
    assert_eq!(apply_checkpoint(&at2, &old, NOW + 7).unwrap_err(), ChainError::CheckpointNotNewer { have: 2, got: 1 });
    // A reader at epoch 1 does not take a checkpoint of epoch 1 either.
    assert_eq!(apply_checkpoint(&s1, &old, NOW + 7).unwrap_err(), ChainError::CheckpointNotNewer { have: 1, got: 1 });

    // Signed by the issuer, not the owner.
    let forged = checkpoint_with(&w, 2, 3, &s1, s1.snapshot(), NOW + 5);
    assert_eq!(apply_checkpoint(&s1, &forged, NOW + 7).unwrap_err(), ChainError::CheckpointNotOwner);
    // The signature does not carry over to another body.
    let mut edited = checkpoint_with(&w, 1, 3, &s1, s1.snapshot(), NOW + 5);
    edited.checkpoint.body.number = 99;
    assert_eq!(apply_checkpoint(&s1, &edited, NOW + 7).unwrap_err(), ChainError::CheckpointNotOwner);
    // A state the hash does not cover (the provider swaps the places).
    let mut swapped = checkpoint_with(&w, 1, 3, &s1, s1.snapshot(), NOW + 5);
    swapped.state.holders.insert([0xAA; 32], [0xBB; 32]);
    assert_eq!(apply_checkpoint(&s1, &swapped, NOW + 7).unwrap_err(), ChainError::CheckpointStateMismatch);
    // Another topology; dated in the future; an impossible lease period.
    let mut other = checkpoint_with(&w, 1, 3, &s1, s1.snapshot(), NOW + 5);
    other.checkpoint.body.topology = TopologyId([9; 32]);
    assert_eq!(apply_checkpoint(&s1, &other, NOW + 7).unwrap_err(), ChainError::WrongTopology);
    let future = checkpoint_with(&w, 1, 3, &s1, s1.snapshot(), NOW + 10 * DAY);
    assert_eq!(apply_checkpoint(&s1, &future, NOW + 7).unwrap_err(), ChainError::FromFuture);
    let mut snap = s1.snapshot();
    let k = *snap.holders.keys().next().unwrap();
    // A place held by a key the same checkpoint revokes contradicts itself.
    snap.revoked.insert(snap.holders[&k]);
    assert_eq!(apply_checkpoint(&s1, &checkpoint_with(&w, 1, 3, &s1, snap, NOW + 5), NOW + 7).unwrap_err(), ChainError::HolderRevoked(k));
    let mut zero = checkpoint_with(&w, 1, 3, &s1, s1.snapshot(), NOW + 5);
    zero.checkpoint.body.lease_secs = 0;
    zero.checkpoint = SignedCheckpoint::sign(&key(1), zero.checkpoint.body.clone(), [8; 32]);
    assert_eq!(apply_checkpoint(&s1, &zero, NOW + 7).unwrap_err(), ChainError::BadLeaseSecs);
}

#[test]
fn a_late_reader_starts_from_a_checkpoint_and_replays_old_revisions_as_of_their_place() {
    let w = world();
    let (_, s1) = first(&w);
    let s2 = accept(&s1, &draft(&w, &s1).seal(), NOW + 10).unwrap();
    // The owner's checkpoint at revision 2; the reader joins 30 days later.
    let cp = checkpoint_with(&w, 1, 1, &s2, s2.snapshot(), NOW + 20);
    let later = NOW + 30 * DAY;
    let fresh = ChainState::start(w.genesis.id(), &w.genesis.encode()).unwrap();
    let st = apply_checkpoint(&fresh, &cp, later).unwrap();
    assert_eq!((st.number(), st.epoch()), (2, 1));
    assert_eq!(st.holders(), s2.holders());

    // The delegation of revision 1 ran out in the meantime (NOW + 1 day); the revision is still
    // valid as of its own date, so a reader that replays the chain from the genesis accepts it.
    let mut d = draft(&w, &fresh);
    d.delegation = deleg(&w, KeyRole::Issuer, 1, 2, 1, NOW + DAY);
    let replayed = accept(&fresh, &d.seal(), later).expect("history is checked as of its place");
    assert_eq!(replayed.number(), 1);
    // A revision dated after the delegation ran out is not.
    let mut d = draft(&w, &replayed);
    d.delegation = deleg(&w, KeyRole::Issuer, 1, 2, 1, NOW + DAY);
    d.body.issued_at = NOW + DAY + 1;
    expect_refused_at(&replayed, "dated after the delegation", &d.seal(), later, &ChainError::Delegation(DelegationError::Expired));
    // And the dates follow the order of the chain: an old key cannot slip in a backdated revision.
    let mut d = draft(&w, &s2);
    d.body.issued_at = NOW - DAY;
    expect_refused_at(&s2, "backdated", &d.seal(), later, &ChainError::BeforePrevious);
}

fn expect_refused_at(st: &ChainState, name: &str, b: &Bundle, now: u64, want: &ChainError) {
    let got = accept(st, b, now).expect_err(&format!("{name}: accepted"));
    assert_eq!(&got, want, "{name}: refused for the wrong reason ({got})");
}

#[test]
fn time_rises_only_from_signed_times_and_a_clock_set_back_past_them_is_refused() {
    let w = world();
    let (_, s0) = first(&w);
    // A call with a clock 50 years ahead accepts a revision dated at its own time; what the state
    // takes in is the signed date, so a clock that jumps forward pins nothing.
    let far = NOW + 50 * 365 * DAY;
    let s1 = accept(&s0, &draft(&w, &s0).seal(), far).unwrap();
    assert!(s1.seen() <= NOW + 2 * DAY, "not the clock that was given");
    let s2 = accept(&s1, &draft(&w, &s1).seal(), NOW + 60).unwrap();
    assert!(s2.seen() >= s1.seen());
    // The same for a lease: the state it hands back has the lease's signed time.
    let (l2, d2) = lease_for(&w, &s2, 4);
    let ok = verify_lease(&s2, &l2, &d2, None, NOW + 10).unwrap();
    assert_eq!(ok.state.seen(), s2.seen().max(l2.body.issued_at));
    // A proof signed later than anything taken in raises `seen` to its date; an older one does not lower it.
    let newer = SignedLease::sign(&key(4), Lease { issued_at: NOW + 200, valid_until: NOW + DAY, ..l2.body.clone() }, [6; 32]);
    let raised = verify_lease(&s2, &newer, &d2, None, NOW + 250).unwrap().state;
    assert_eq!(raised.seen(), s2.seen().max(NOW + 200));
    let older = SignedLease::sign(&key(4), Lease { issued_at: NOW - 500, valid_until: NOW + DAY, ..l2.body.clone() }, [6; 32]);
    assert_eq!(verify_lease(&raised, &older, &d2, None, NOW + 250).unwrap().state.seen(), raised.seen());
    // A call with a far-ahead clock finds the proof expired, and hands back no state with that time.
    assert!(verify_lease(&s2, &l2, &d2, None, far).is_err());
    assert!(verify_lease(&s2, &l2, &d2, None, NOW + 10).is_ok(), "nothing was pinned");

    // A revision dated a little before the newest one (inside the skew) does not lower `seen`.
    let mut d = draft(&w, &s2);
    d.body.issued_at = s2.seen().saturating_sub(100);
    assert_eq!(accept(&s2, &d.seal(), NOW + 60).unwrap().seen(), s2.seen());

    // A clock set back past the newest signed time (beyond the skew) is refused everywhere.
    let mut d = draft(&w, &s2);
    d.body.issued_at = NOW + DAY;
    let late = accept(&s2, &d.seal(), NOW + DAY).unwrap();
    let behind = NOW + DAY - ct_topology::revision::MAX_SKEW_SECS - 50;
    assert!(late.seen() > behind + ct_topology::revision::MAX_SKEW_SECS);
    assert!(matches!(accept(&late, &draft(&w, &late).seal(), behind), Err(ChainError::ClockBehind(_))));
    let (ll, ld) = lease_for(&w, &late, 4);
    assert!(matches!(verify_lease(&late, &ll, &ld, None, behind), Err(LeaseError::ClockBehind(_))));
    let cp = checkpoint_with(&w, 1, 2, &late, late.snapshot(), NOW + 5);
    assert!(matches!(apply_checkpoint(&late, &cp, behind), Err(ChainError::ClockBehind(_))));
    assert!(late.clock(behind).is_err());
    // Inside the skew the call is served, at the signed time (never earlier).
    let inside = late.seen() - ct_topology::revision::MAX_SKEW_SECS;
    assert_eq!(late.clock(inside), Ok(late.seen()));
    assert_eq!(late.clock(late.seen() + 7), Ok(late.seen() + 7));

    // An issuer that signs into the future moves `seen` by at most the skew beyond the reader's clock.
    let mut d = draft(&w, &s0);
    d.body.issued_at = NOW + 100 + ct_topology::revision::MAX_SKEW_SECS;
    let ahead = accept(&s0, &d.seal(), NOW + 100).unwrap();
    assert_eq!(ahead.seen(), NOW + 100 + ct_topology::revision::MAX_SKEW_SECS);
    let mut d = draft(&w, &s0);
    d.body.issued_at = NOW + 101 + ct_topology::revision::MAX_SKEW_SECS;
    assert_eq!(accept(&s0, &d.seal(), NOW + 100).unwrap_err(), ChainError::FromFuture);
    // And a reader whose clock is a little behind that signer is still served.
    let mut d = draft(&w, &ahead);
    d.body.issued_at = NOW + 100;
    assert!(accept(&ahead, &d.seal(), NOW + 100).is_ok());
}

#[test]
fn a_head_is_current_only_while_its_issuer_has_a_delegation_in_force() {
    let w = world();
    let (_, s0) = first(&w);
    // Revision 1 was signed under a delegation of the issuer key that ends one hour after it.
    let mut d = draft(&w, &s0);
    d.delegation = deleg(&w, KeyRole::Issuer, 1, 2, 1, NOW + 3600);
    let s1 = accept(&s0, &d.seal(), NOW).unwrap();
    assert_eq!(s1.current_until(), NOW + 3600);
    let (l, ld) = lease_for(&w, &s1, 4); // the signer wrote a day
    assert_eq!(vl(&s1, &l, &ld, NOW + 10), Ok(NOW + 3600), "the proof ends with the issuer's delegation");
    assert_eq!(vl(&s1, &l, &ld, NOW + 3600), Err(LeaseError::Expired));

    // The owner renews the delegation of the same key and epoch: the head is current again.
    let renewal = deleg(&w, KeyRole::Issuer, 1, 2, 1, NOW + 10 * DAY);
    let v = verify_lease(&s1, &l, &ld, Some(&renewal), NOW + 7200).unwrap();
    assert_eq!(v.until, NOW + DAY, "now the lease itself is what ends it");
    // A renewal of another key, another epoch, one the owner did not sign, or one that ran out.
    for (name, r, want) in [
        ("another key", deleg(&w, KeyRole::Issuer, 1, 3, 1, NOW + 10 * DAY), LeaseError::RenewalNotForTheHead),
        ("another epoch", deleg(&w, KeyRole::Issuer, 1, 2, 2, NOW + 10 * DAY), LeaseError::RenewalNotForTheHead),
        ("not the owner's", deleg(&w, KeyRole::Issuer, 5, 2, 1, NOW + 10 * DAY), LeaseError::Delegation(DelegationError::NotSignedByOwner)),
        ("ran out", deleg(&w, KeyRole::Issuer, 1, 2, 1, NOW + 7000), LeaseError::Delegation(DelegationError::Expired)),
        ("lease role", deleg(&w, KeyRole::Lease, 1, 2, 1, NOW + 10 * DAY), LeaseError::Delegation(DelegationError::WrongRole)),
    ] {
        assert_eq!(verify_lease(&s1, &l, &ld, Some(&r), NOW + 7200).unwrap_err(), want, "{name}");
    }

    // The attack: the expired key back-dates a revision to the last second of its delegation.
    // As a step of the chain it is valid when replayed days later ...
    let later = NOW + 5 * DAY;
    let mut d = draft(&w, &s1);
    d.delegation = deleg(&w, KeyRole::Issuer, 1, 2, 1, NOW + 3600);
    d.body.issued_at = NOW + 3600;
    let s2 = accept(&s1, &d.seal(), later).expect("history is checked as of its place");
    // ... but nobody can make it current: a proof signed days later is not enough.
    let lease = SignedLease::sign(&key(4), Lease { meta: Meta::default(), topology: w.genesis.id(), epoch: 1, number: s2.number(), head: *s2.head(), issued_at: later, valid_until: later + DAY }, [6; 32]);
    let lease_deleg = deleg(&w, KeyRole::Lease, 1, 4, 1, later + 30 * DAY);
    assert_eq!(vl(&s2, &lease, &lease_deleg, later + 10), Err(LeaseError::Expired));

    // After a checkpoint the owner states how long the head counts as current, and there is no issuer to renew.
    let mut cp = checkpoint_with(&w, 1, 2, &s1, s1.snapshot(), NOW + 5);
    cp.checkpoint.body.current_until = NOW + 500;
    cp.checkpoint = SignedCheckpoint::sign(&key(1), cp.checkpoint.body.clone(), [8; 32]);
    let at = apply_checkpoint(&s1, &cp, NOW + 6).unwrap();
    assert_eq!(at.current_until(), NOW + 500);
    let (l2, ld2) = {
        let body = Lease { meta: Meta::default(), topology: w.genesis.id(), epoch: 2, number: at.number(), head: *at.head(), issued_at: NOW, valid_until: NOW + DAY };
        (SignedLease::sign(&key(4), body, [6; 32]), deleg(&w, KeyRole::Lease, 1, 4, 2, NOW + 365 * DAY))
    };
    assert_eq!(vl(&at, &l2, &ld2, NOW + 10), Ok(NOW + 500));
    let r = deleg(&w, KeyRole::Issuer, 1, 2, 2, NOW + 10 * DAY);
    assert_eq!(verify_lease(&at, &l2, &ld2, Some(&r), NOW + 10).unwrap_err(), LeaseError::RenewalNotForTheHead);
}

// ---------------------------------------------------------------------------- the lease

#[test]
fn the_revision_limits_the_lease_and_the_lease_never_outlives_its_key() {
    let w = world();
    let (_, s0) = first(&w);
    let mut d = draft(&w, &s0);
    d.body.lease_secs = 3600;
    let s1 = accept(&s0, &d.seal(), NOW).unwrap();
    assert_eq!(s1.lease_secs(), 3600);
    // The signer wrote a day; the revision allows an hour.
    let (l, d1) = lease_for(&w, &s1, 4);
    assert_eq!(vl(&s1, &l, &d1, NOW + 10), Ok(NOW + 3600));
    assert_eq!(vl(&s1, &l, &d1, NOW + 3600), Err(LeaseError::Expired));
    // A delegation that ends sooner ends the proof with it.
    let short = deleg(&w, KeyRole::Lease, 1, 4, 1, NOW + 100);
    assert_eq!(vl(&s1, &l, &short, NOW + 10), Ok(NOW + 100));
    assert_eq!(vl(&s1, &l, &short, NOW + 100), Err(LeaseError::Expired));
    assert_eq!(vl(&s1, &l, &short, NOW + 101), Err(LeaseError::Delegation(DelegationError::Expired)));

    // The period itself is bounded in the revision.
    for bad in [0, MAX_LEASE_SECS + 1, u64::MAX] {
        let mut d = draft(&w, &s0);
        d.body.lease_secs = bad;
        expect_refused(&w, &s0, "lease_secs out of range", &d.seal(), &ChainError::BadLeaseSecs);
    }
    let mut d = draft(&w, &s0);
    d.body.lease_secs = MAX_LEASE_SECS;
    assert!(accept(&s0, &d.seal(), NOW).is_ok());
}

// -------------------------------------------------------------------- versions and the reserved fields

fn newer() -> Meta {
    Meta::critical(2)
}

#[test]
fn an_object_that_needs_a_newer_reader_is_refused_by_name_and_never_misread() {
    let w = world();
    let (b1, s1) = first(&w);
    let reason = |e: ct_topology::codec::DecodeError| {
        assert!(e.needs_newer_version(), "refused for another reason: {e}");
        assert!(e.to_string().contains("newer version needed"));
    };
    let mut g = w.genesis.clone();
    g.meta = newer();
    reason(Genesis::decode(&g.encode()).unwrap_err());

    let mut dbody = b1.delegation.body.clone();
    dbody.meta = newer();
    reason(SignedDelegation::decode(&SignedDelegation::sign(&key(1), dbody, [3; 32]).encode()).unwrap_err());

    let (l, _) = lease_for(&w, &s1, 4);
    let mut lbody = l.body.clone();
    lbody.meta = newer();
    reason(SignedLease::decode(&SignedLease::sign(&key(4), lbody, [6; 32]).encode()).unwrap_err());

    let mut rbody = b1.revision.body.clone();
    rbody.meta = newer();
    reason(SignedRevision::decode(&SignedRevision::sign(&key(2), rbody, [5; 32]).encode()).unwrap_err());

    let cp = checkpoint_with(&w, 1, 2, &s1, s1.snapshot(), NOW);
    let mut cbody = cp.checkpoint.body.clone();
    cbody.meta = newer();
    let cp_newer = CheckpointBundle { checkpoint: SignedCheckpoint::sign(&key(1), cbody, [8; 32]), state: cp.state.clone() };
    reason(CheckpointBundle::decode(&cp_newer.encode()).unwrap_err());

    let mut bundle = b1.clone();
    let rep = RepairBody { meta: newer(), topology: w.genesis.id(), slot: [3; 32], old_holder: [1; 32], new_holder: [2; 32], number: 2 };
    bundle.repairs = vec![SignedRepair::sign(&key(1), rep, [4; 32])];
    reason(Bundle::decode(&bundle.encode()).unwrap_err());

    // The position two readers exchange carries the same header.
    let mut p = s1.position().encode();
    p[0] = 2;
    p[1] = 2;
    reason(Position::decode(&p).unwrap_err());

    // A threshold other than one is an owner's wish this build would not honour: refused, not ignored.
    let mut multi = w.genesis.clone();
    multi.threshold = 2;
    reason(Genesis::decode(&multi.encode()).unwrap_err());
}

#[test]
fn what_a_newer_writer_marks_as_ignorable_is_kept_verbatim_and_current_objects_have_no_extension() {
    let w = world();
    let (_, s0) = first(&w);
    // Version 2 that an old reader may read (min_reader 1) with an extension block.
    let ext = Meta::ignorable(2, vec![1, 2, 3]).unwrap();
    let mut d = draft(&w, &s0);
    d.body.meta = ext.clone();
    d.delegation = SignedDelegation::sign(&key(1), Delegation { meta: ext.clone(), ..d.delegation.body.clone() }, [3; 32]);
    let b = d.seal();
    let decoded = Bundle::decode(&b.encode()).expect("readable by this build");
    assert_eq!(decoded.revision.body.meta, ext);
    assert_eq!(decoded.encode(), b.encode(), "the extension is kept, so signatures and the head still check");
    let s1 = accept(&s0, &decoded, NOW).expect("accepted with the extension unread");
    assert_eq!(*s1.head(), b.revision.head_hash());

    // The same bytes in an object of the version this build writes are content nobody agreed on:
    // patched in at the byte level, as no constructor makes it.
    let plain = draft(&w, &s0).seal();
    let body_bytes = plain.revision.body.encode();
    let with_ext = |version: u8, min: u8, ext: &[u8]| {
        let mut v = body_bytes[..body_bytes.len() - 4].to_vec();
        v[0] = version;
        v[1] = min;
        v.extend((ext.len() as u32).to_le_bytes());
        v.extend(ext);
        v.extend(plain.revision.signature.encode());
        SignedRevision::decode(&v)
    };
    let e = with_ext(1, 1, &[1]).unwrap_err();
    assert!(!e.needs_newer_version() && e.reason.contains("extension"), "{e}");
    // A header that contradicts itself is damage, not a newer version.
    for (v, m) in [(1, 0), (1, 2)] {
        let e = with_ext(v, m, &[]).unwrap_err();
        assert!(e.reason.contains("malformed version header"), "{e}");
    }
    // The extension is bounded.
    assert_eq!(with_ext(2, 1, &[0; 257]).unwrap_err().reason, "longer than allowed");
    assert!(with_ext(2, 1, &[0; 256]).is_ok());
    assert!(Meta::ignorable(2, vec![0; 257]).is_err());
}

#[test]
fn no_constructor_makes_critical_content_under_a_low_min_reader() {
    // The rule for writers: critical content raises min_reader to its version, only what may be
    // ignored goes into ext. The fields are private; these are the ways to make a header.
    for v in 1..=6u8 {
        let c = Meta::critical(v);
        assert_eq!((c.version(), c.min_reader()), (v, v));
        assert!(c.ext().is_empty(), "critical content has no extension block to hide in");
        match Meta::ignorable(v, vec![9]) {
            Ok(m) => {
                assert!(v > ct_topology::codec::FORMAT_VERSION);
                assert_eq!(m.min_reader(), ct_topology::codec::FORMAT_VERSION, "ignorable means an older reader may read the rest");
                assert_eq!(m.ext(), &[9]);
            }
            Err(_) => assert!(v <= ct_topology::codec::FORMAT_VERSION, "an extension is refused for the versions this build defines"),
        }
    }
    assert_eq!(Meta::default(), Meta::current());
    // A reader of this build refuses every critical object above its version, by name.
    let w = world();
    for v in 2..=6u8 {
        let mut g = w.genesis.clone();
        g.meta = Meta::critical(v);
        assert!(Genesis::decode(&g.encode()).unwrap_err().needs_newer_version());
    }
}

#[test]
fn a_genesis_with_a_recovery_key_is_refused_until_a_version_defines_it() {
    let w = world();
    let mut with = w.genesis.clone();
    with.recovery = Some(key(5).public().clone());
    assert_ne!(with.id(), w.genesis.id(), "the id commits to it");
    let e = Genesis::decode(&with.encode()).unwrap_err();
    assert!(e.needs_newer_version(), "{e}");
    assert!(matches!(ChainState::start(with.id(), &with.encode()), Err(StartError::Genesis(_))), "no reader starts from it");
}

// ------------------------------------------------------------------------- head and split views

#[test]
fn the_head_is_the_hash_of_the_body_so_a_resigned_revision_keeps_it() {
    let w = world();
    let (_, s0) = first(&w);
    let d = draft(&w, &s0);
    let a = SignedRevision::sign(&d.signer, d.body.clone(), [1; 32]);
    let b = SignedRevision::sign(&d.signer, d.body.clone(), [2; 32]);
    assert_ne!(a.signature.encode(), b.signature.encode(), "ML-DSA signatures are randomized");
    assert_eq!(a.head_hash(), b.head_hash());
    assert_eq!(a.head_hash(), a.body.head_hash());
}

#[test]
fn two_readers_compare_positions_and_equivocation_has_a_proof() {
    let w = world();
    let (_, s1) = first(&w);
    let s2 = accept(&s1, &draft(&w, &s1).seal(), NOW).unwrap();
    let p = |s: &ChainState| s.position();
    assert_eq!(compare(&p(&s1), &p(&s1)), Relation::Same);
    assert_eq!(compare(&p(&s1), &p(&s2)), Relation::PeerAhead);
    assert_eq!(compare(&p(&s2), &p(&s1)), Relation::PeerBehind);
    let mut other = p(&s1);
    other.topology = TopologyId([5; 32]);
    assert_eq!(compare(&p(&s1), &other), Relation::OtherTopology);
    assert_eq!(Position::decode(&p(&s2).encode()).unwrap(), p(&s2));
    assert!(Position::decode(&p(&s2).encode()[..20]).is_err());

    // Two different revision 2s under one epoch, both signed by the delegated issuer.
    let a = draft(&w, &s1).seal();
    let mut d = draft(&w, &s1);
    d.body.slices_root = [0x55; 32];
    let b = d.seal();
    let sa = accept(&s1, &a, NOW).unwrap();
    let sb = accept(&s1, &b, NOW).unwrap();
    assert_eq!(compare(&sa.position(), &sb.position()), Relation::Diverged);
    let Split::Equivocation(proof) = classify_split(&w.genesis, (&a.revision, &a.delegation), (&b.revision, &b.delegation)).expect("proof") else { panic!("one key signed both: equivocation") };
    assert_eq!((proof.epoch, proof.number), (1, 2));
    assert_eq!(proof.issuer, key(2).public().fingerprint());
    assert_eq!(proof.heads, [a.revision.head_hash(), b.revision.head_hash()]);

    // The same revision signed twice is not equivocation.
    let again = Bundle { revision: SignedRevision::sign(&key(2), a.revision.body.clone(), [99; 32]), ..a.clone() };
    assert_eq!(classify_split(&w.genesis, (&a.revision, &a.delegation), (&again.revision, &again.delegation)), Err(EquivocationError::SameRevision));
    // Different numbers or epochs are a catch-up or an old branch, not proof.
    let c = draft(&w, &s2).seal();
    assert_eq!(classify_split(&w.genesis, (&a.revision, &a.delegation), (&c.revision, &c.delegation)), Err(EquivocationError::DifferentNumber));
    let e2 = under_epoch_2(&w, &s1).seal();
    assert_eq!(classify_split(&w.genesis, (&a.revision, &a.delegation), (&e2.revision, &e2.delegation)), Err(EquivocationError::DifferentEpoch));
    // A revision nobody delegated cannot be part of a proof; the provider cannot frame the issuer.
    let mut forged = b.clone();
    forged.revision.body.slices_root = [0x66; 32];
    assert_eq!(
        classify_split(&w.genesis, (&a.revision, &a.delegation), (&forged.revision, &forged.delegation)),
        Err(EquivocationError::NotAValidRevision(1, ChainErrorKind::BadSignature))
    );
    // Each other way a revision can fail to be one of the issuer's: another topology, an epoch
    // its delegation does not carry, a delegation that had run out when it was dated.
    type Tweak = fn(&mut Draft, &World);
    let kinds: [(&str, Tweak, ChainErrorKind); 3] = [
        ("another topology", |d, _| d.body.topology = TopologyId([0x42; 32]), ChainErrorKind::WrongTopology),
        ("epoch of another delegation", |d, _| d.body.epoch = 2, ChainErrorKind::EpochNotDelegation),
        ("delegation run out", |d, w| d.delegation = deleg(w, KeyRole::Issuer, 1, 2, 1, NOW - 1), ChainErrorKind::Delegation(DelegationError::Expired)),
    ];
    for (name, tweak, kind) in kinds {
        let mut d = draft(&w, &s1);
        tweak(&mut d, &w);
        let odd = d.seal();
        assert_eq!(
            classify_split(&w.genesis, (&a.revision, &a.delegation), (&odd.revision, &odd.delegation)),
            Err(EquivocationError::NotAValidRevision(1, kind)),
            "{name}"
        );
    }
    let mut stranger = d_sign_with(&w, &s1, 6);
    stranger.delegation = a.delegation.clone();
    assert_eq!(
        classify_split(&w.genesis, (&a.revision, &a.delegation), (&stranger.revision, &stranger.delegation)),
        Err(EquivocationError::NotAValidRevision(1, ChainErrorKind::IssuerNotDelegate))
    );
}

fn d_sign_with(w: &World, st: &ChainState, seed: u8) -> Bundle {
    let mut d = draft(w, st);
    d.body.slices_root = [0x77; 32];
    d.body.issuer = key(seed).public().fingerprint();
    d.signer = key(seed);
    d.seal()
}

// ------------------------------------------------------------------------------ naming keys

#[test]
fn a_machine_holds_keys_of_its_own_places_and_cannot_name_the_others() {
    let id = TopologyId([1; 32]);
    let (a, b) = (slot("api", 0), slot("api", 1));
    let ka = slot_key(&id, &SECRET, &a);
    assert_eq!(ref_of(&ka), slot_ref(&id, &SECRET, &a), "the machine names its own place from its key");
    assert_ne!(ka, slot_key(&id, &SECRET, &b));
    assert_ne!(ka, SECRET);
    assert_ne!(ref_of(&ka), ka, "the name does not show the key");
    // What the machine can try with what it holds: use its key where the secret goes.
    assert_ne!(slot_ref(&id, &ka, &b), slot_ref(&id, &SECRET, &b));
    // Places and channels are keyed apart.
    let key_c = ChannelKey { connection: n("api-db"), acceptor: slot("db", 0), initiator: Some(a.clone()) };
    let kc = channel_key(&id, &SECRET, &key_c);
    assert_ne!(kc, ka);
    assert_eq!(ref_of(&kc), channel_ref(&id, &SECRET, &key_c));
    let other_channel = ChannelKey { initiator: Some(b), ..key_c.clone() };
    assert_ne!(channel_key(&id, &SECRET, &other_channel), kc);
    assert_ne!(channel_ref(&id, &ka, &other_channel), channel_ref(&id, &SECRET, &other_channel));
}

// ------------------------------------------------------------------------- bounded state

fn filler_state(n: usize) -> CheckpointState {
    let mut s = CheckpointState::default();
    for i in 0..n {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        s.holders.insert(k, [0xF0; 32]);
    }
    s
}

#[test]
fn the_places_a_reader_remembers_are_bounded_and_only_a_checkpoint_makes_room() {
    let w = world();
    let fresh = ChainState::start(w.genesis.id(), &w.genesis.encode()).unwrap();
    let mut at = fresh.clone();
    // A checkpoint at the limit is taken; one over is refused (as bytes and as a value).
    let full = checkpoint_with(&w, 1, 1, &at, filler_state(MAX_HOLDERS), NOW);
    at = apply_checkpoint(&at, &full, NOW).unwrap();
    assert_eq!(at.holders().len(), MAX_HOLDERS);
    let over = checkpoint_with(&w, 1, 1, &fresh, filler_state(MAX_HOLDERS + 1), NOW);
    assert_eq!(apply_checkpoint(&fresh, &over, NOW).unwrap_err(), ChainError::TooLarge);
    assert_eq!(CheckpointBundle::decode(&over.encode()).unwrap_err().reason, "more elements than allowed");
    // A revision that would add places beyond the limit is refused.
    let b = draft(&w, &at).seal();
    assert_eq!(accept(&at, &b, NOW).unwrap_err(), ChainError::TooManyPlaces);
    // The owner's checkpoint of a smaller state gives room again.
    let room = checkpoint_with(&w, 1, 2, &at, CheckpointState::default(), NOW + 1);
    let cleared = apply_checkpoint(&at, &room, NOW + 2).unwrap();
    assert!(accept(&cleared, &under_epoch_2(&w, &cleared).seal(), NOW + 3).is_ok());

    // One revision carries at most that many lines, and that many revoked keys.
    let mut d = draft(&w, &fresh);
    let line = d.admissions[0].clone();
    d.admissions = vec![line; MAX_ADMISSIONS + 1];
    assert_eq!(accept(&fresh, &d.seal(), NOW).unwrap_err(), ChainError::TooLarge);
    let mut d = draft(&w, &fresh);
    d.body.revoked = (0..=MAX_REVOKED as u32).map(|i| { let mut k = [0u8; 32]; k[..4].copy_from_slice(&i.to_be_bytes()); k }).collect();
    assert_eq!(accept(&fresh, &d.seal(), NOW).unwrap_err(), ChainError::TooLarge);
}

// ------------------------------------------------------------------------- the end of the numbers

#[test]
fn nothing_overflows_at_the_last_value() {
    let w = world();
    let fresh = ChainState::start(w.genesis.id(), &w.genesis.encode()).unwrap();
    let mut cp = checkpoint_with(&w, 1, u64::MAX, &fresh, CheckpointState::default(), u64::MAX);
    cp.checkpoint.body.number = u64::MAX;
    cp.checkpoint.body.head = [3; 32];
    cp.checkpoint = SignedCheckpoint::sign(&key(1), cp.checkpoint.body.clone(), [8; 32]);
    let end = apply_checkpoint(&fresh, &cp, u64::MAX).expect("the last number is a legal state");
    assert_eq!((end.number(), end.epoch(), end.seen()), (u64::MAX, u64::MAX, u64::MAX));

    // The revision after it cannot exist, and asking does not panic.
    let mut d = draft(&w, &fresh);
    d.body.number = u64::MAX;
    d.body.prev = [3; 32];
    d.body.epoch = u64::MAX;
    d.delegation = deleg(&w, KeyRole::Issuer, 1, 2, u64::MAX, u64::MAX);
    d.body.issued_at = u64::MAX;
    assert_eq!(accept(&end, &d.seal(), u64::MAX).unwrap_err(), ChainError::NumberOverflow);

    // Times at the end of the range: a proof dated at the last second, the clock at the last second.
    let lease = SignedLease::sign(&key(4), Lease { meta: Meta::default(), topology: w.genesis.id(), epoch: u64::MAX, number: u64::MAX, head: [3; 32], issued_at: u64::MAX - 5, valid_until: u64::MAX }, [6; 32]);
    let ld = SignedDelegation::sign(&key(1), Delegation { meta: Meta::default(), topology: w.genesis.id(), role: KeyRole::Lease, key: key(4).public().clone(), epoch: u64::MAX, not_after: u64::MAX }, [3; 32]);
    assert_eq!(vl(&end, &lease, &ld, u64::MAX), Err(LeaseError::Expired));
    assert_eq!(vl(&end, &lease, &ld, u64::MAX - 10), Err(LeaseError::Expired), "the state has seen the last second");
}

// --------------------------------------------------------------------------- more fuzz

#[test]
fn fuzz_the_decoders_of_checkpoint_position_and_genesis() {
    let w = world();
    let (_, s1) = first(&w);
    let cp = checkpoint_with(&w, 1, 2, &s1, s1.snapshot(), NOW);
    fuzz_bytes(11, &cp.encode(), |x| CheckpointBundle::decode(x).ok().map(|v| v.encode()), 1500);
    fuzz_bytes(12, &s1.position().encode(), |x| Position::decode(x).ok().map(|v| v.encode()), 1500);
    let g = w.genesis.clone();
    fuzz_bytes(13, &g.encode(), |x| Genesis::decode(x).ok().map(|v| v.encode()), 2000);
    fuzz_bytes(14, &s1.snapshot().encode(), |x| CheckpointState::decode(x).ok().map(|v| v.encode()), 1500);
    assert_eq!(CheckpointBundle::decode(&cp.encode()).unwrap(), cp);
    // Places out of order are not one encoding.
    let mut bytes = s1.snapshot().encode();
    let (first, second) = (4, 4 + 64);
    let a: Vec<u8> = bytes[first..first + 64].to_vec();
    let b: Vec<u8> = bytes[second..second + 64].to_vec();
    bytes[first..first + 64].copy_from_slice(&b);
    bytes[second..second + 64].copy_from_slice(&a);
    assert!(CheckpointState::decode(&bytes).unwrap_err().reason.contains("strictly increasing"));
}

// ----------------------------------------------------------- races, conflicts, signer, age

#[test]
fn two_keys_of_one_epoch_racing_is_a_conflict_and_not_proof_against_either() {
    let w = world();
    let (_, s1) = first(&w);
    let a = draft(&w, &s1).seal();
    // A second keeper, with a key the owner delegated under the same epoch, signs another revision 2.
    let mut d = draft(&w, &s1);
    d.delegation = deleg(&w, KeyRole::Issuer, 1, 3, 1, NOW + 365 * DAY);
    d.signer = key(3);
    d.body.issuer = key(3).public().fingerprint();
    d.body.slices_root = [0x31; 32];
    let b = d.seal();
    let Split::KeeperRace(r) = classify_split(&w.genesis, (&a.revision, &a.delegation), (&b.revision, &b.delegation)).unwrap() else { panic!("two keys: a race, not equivocation") };
    assert_eq!(r.issuers, [key(2).public().fingerprint(), key(3).public().fingerprint()]);
    assert_eq!((r.epoch, r.number), (1, 2));
    // One key signing different content for one number is equivocation, also after a lost upload.
    let mut d = draft(&w, &s1);
    d.body.slices_root = [0x32; 32];
    let c = d.seal();
    assert!(matches!(classify_split(&w.genesis, (&a.revision, &a.delegation), (&c.revision, &c.delegation)), Ok(Split::Equivocation(p)) if p.issuer == key(2).public().fingerprint()));
}

#[test]
fn one_checkpoint_per_epoch_the_signer_refuses_and_readers_report() {
    let w = world();
    let (_, s1) = first(&w);
    // Signer side.
    let mut signer = CheckpointSigner::new(None);
    let body = |epoch: u64, at: u64| checkpoint_with(&w, 1, epoch, &s1, s1.snapshot(), at).checkpoint.body;
    assert!(signer.sign(&key(1), body(2, NOW + 1), [8; 32]).is_ok());
    assert_eq!(signer.highest(), Some(2));
    assert_eq!(signer.sign(&key(1), body(2, NOW + 2), [8; 32]).unwrap_err(), SignerError::EpochNotAbove { highest: 2 });
    assert_eq!(signer.sign(&key(1), body(1, NOW + 2), [8; 32]).unwrap_err(), SignerError::EpochNotAbove { highest: 2 });
    assert_eq!(signer.highest(), Some(2), "a refusal changes nothing");
    assert!(signer.sign(&key(1), body(3, NOW + 3), [8; 32]).is_ok());
    // A signer restored from storage keeps the rule.
    assert!(CheckpointSigner::new(Some(3)).sign(&key(1), body(3, NOW + 4), [8; 32]).is_err());

    // Reader side: an owner that signed twice anyway (lost state, two machines).
    let one = checkpoint_with(&w, 1, 2, &s1, s1.snapshot(), NOW + 1);
    let two = checkpoint_with(&w, 1, 2, &s1, s1.snapshot(), NOW + 2);
    let (h1, h2) = (one.checkpoint.body.hash(), two.checkpoint.body.hash());
    assert_ne!(h1, h2);
    let at = apply_checkpoint(&s1, &one, NOW + 6).unwrap();
    assert_eq!(apply_checkpoint(&at, &two, NOW + 7).unwrap_err(), ChainError::CheckpointConflict { epoch: 2, first: h1, second: h2 });
    assert_eq!(apply_checkpoint(&at, &one, NOW + 7).unwrap_err(), ChainError::CheckpointNotNewer { have: 2, got: 2 }, "the same one again is a replay, not a conflict");
    // The reader that had the other first reports the same pair the other way round.
    let at_two = apply_checkpoint(&s1, &two, NOW + 6).unwrap();
    assert_eq!(apply_checkpoint(&at_two, &one, NOW + 7).unwrap_err(), ChainError::CheckpointConflict { epoch: 2, first: h2, second: h1 });
    // After revisions of the epoch the conflict is still reported.
    let next = accept(&at, &under_epoch_2(&w, &at).seal(), NOW + 8).unwrap();
    assert!(matches!(apply_checkpoint(&next, &two, NOW + 9), Err(ChainError::CheckpointConflict { epoch: 2, .. })));
    // The epoch bump is the only correction: both kinds of reader take it.
    let fix = checkpoint_with(&w, 1, 3, &s1, s1.snapshot(), NOW + 10);
    assert_eq!(apply_checkpoint(&at, &fix, NOW + 11).unwrap().epoch(), 3);
    assert_eq!(apply_checkpoint(&at_two, &fix, NOW + 11).unwrap().epoch(), 3);
    assert_eq!(apply_checkpoint(&next, &fix, NOW + 11).unwrap().epoch(), 3);

    // Anybody with the genesis can check the pair.
    assert_eq!(prove_checkpoint_conflict(&w.genesis, &one.checkpoint, &two.checkpoint), Some((2, [h1, h2])));
    assert_eq!(prove_checkpoint_conflict(&w.genesis, &one.checkpoint, &one.checkpoint), None);
    assert_eq!(prove_checkpoint_conflict(&w.genesis, &one.checkpoint, &fix.checkpoint), None, "other epochs");
    let forged = checkpoint_with(&w, 2, 2, &s1, s1.snapshot(), NOW + 3);
    assert_eq!(prove_checkpoint_conflict(&w.genesis, &one.checkpoint, &forged.checkpoint), None, "signed by somebody else");
}

#[test]
fn a_reader_that_has_seen_nothing_takes_only_a_checkpoint_that_is_not_too_old() {
    let w = world();
    let (_, s1) = first(&w);
    let cp = checkpoint_with(&w, 1, 2, &s1, s1.snapshot(), NOW);
    let fresh = ChainState::start(w.genesis.id(), &w.genesis.encode()).unwrap();
    let at_limit = NOW + DEFAULT_MAX_CHECKPOINT_AGE_SECS;
    assert!(apply_checkpoint(&fresh, &cp, at_limit).is_ok());
    assert_eq!(apply_checkpoint(&fresh, &cp, at_limit + 1).unwrap_err(), ChainError::CheckpointTooOld);
    // The caller sets its own limit, either way.
    assert!(apply_checkpoint_with(&fresh, &cp, at_limit + 1, DEFAULT_MAX_CHECKPOINT_AGE_SECS + 10).is_ok());
    assert_eq!(apply_checkpoint_with(&fresh, &cp, NOW + 101, 100).unwrap_err(), ChainError::CheckpointTooOld);
    // A reader that already follows the chain is not bound by it: the checkpoint is newer by epoch.
    assert!(apply_checkpoint(&s1, &cp, at_limit + 1).is_ok());
}
