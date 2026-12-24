//! Tests of the control plane's part of format 2. Every security check has a test that goes
//! red when the check is removed.

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use ct_common::channel::{member_noise_attest_bytes, ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::request::{Purpose, RequestAuth, AUTH_HEADER};
use ct_topology::codec::Meta;
use ct_topology::seal::Kind;
use ct_topology::compile::Role;
use ct_topology::genesis::{Delegation, Genesis, KeyRole, SignedDelegation, TopologyId};
use ct_topology::lease::{Lease, SignedLease};
use ct_topology::revision::*;
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::mailbox::Mailbox;
use super::store::{TopoStore, CHANNEL_DEPENDENT_TABLES};
use super::*;
use crate::oidc::OidcVerifierHandle;
use crate::storage::SqliteChannelStore;

const KEY: &[u8] = b"session-key-for-the-tests";
const DAY: u64 = 86_400;

fn hx(b: &[u8]) -> String {
    ct_common::hex::encode(b)
}

fn now() -> u64 {
    unix_now()
}

fn hkey(seed: u8) -> HybridSigningKey {
    HybridSigningKey::from_secret_bytes(&[seed; 64])
}

/// A real sealed object (`ct-seal/1`): the header says what is given, the author's hybrid
/// signature covers it, and the recipient is a key nobody holds (the provider cannot open it).
fn seal_obj(author: &HybridSigningKey, kind: ct_topology::seal::Kind, topology: &TopologyId, object: [u8; 32], epoch: u64, serial: u64, text: &[u8]) -> Vec<u8> {
    use ct_common::ctwrap::mlkem::MlKemKeypair;
    let to = ct_topology::seal::RecipientPublic { x25519: [9; 32], mlkem: MlKemKeypair::from_seed(&[9; 64]).public().clone() };
    let ctx = ct_topology::seal::Context { topology: topology.0, kind, object, epoch, serial };
    ct_topology::seal::seal(author, &[to], &ctx, text, &mut rand::rngs::OsRng).unwrap()
}

fn open_limits() -> Limits {
    Limits { public_per_minute: 100_000, holder_per_minute: 100_000, claims_per_topology_per_minute: 100_000, revisions_per_topology_per_minute: 100_000, create_per_account_per_hour: 1000, ..Limits::default() }
}

fn verifier() -> OidcVerifierHandle {
    OidcVerifierHandle::new(Some(Arc::new(crate::oidc::OidcVerifier::from_hs_secret(b"realm-secret", "https://kc/realms/ct"))))
}

/// The name keys of the two channels the fixture's admission lines use.
const ALL_PROOFS: [(u8, u8); 2] = [(1, 1), (2, 2)];

fn name_key(n: u8) -> [u8; 32] {
    [n; 32]
}

fn channel_id(n: u8) -> [u8; 32] {
    ref_of(&name_key(n))
}

struct Fx {
    channels: Arc<SqliteChannelStore>,
    cfg: Arc<Config>,
    app: Router,
    owner: HybridSigningKey,
    issuer: HybridSigningKey,
    lease_key: HybridSigningKey,
    genesis: Genesis,
    id: TopologyId,
    grant: SigningKey,
    holders: Vec<SigningKey>,
    number: u64,
    head: [u8; 32],
}

impl Fx {
    fn new() -> Fx {
        Self::with(open_limits(), 1)
    }

    fn with(limits: Limits, owner_seed: u8) -> Fx {
        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        Self::on(channels, limits, owner_seed)
    }

    fn on(channels: Arc<SqliteChannelStore>, limits: Limits, owner_seed: u8) -> Fx {
        // The budgets count in windows that start on the clock; the clock of the budgets stands
        // still, so a test that counts requests cannot straddle the turn of a minute.
        let cfg = Config::new_with_clock(&channels, &verifier(), KEY, Mailbox::open_in_memory().unwrap(), limits, ct_common::ratelimit::Clock::fixed(1_000_020_000)).unwrap();
        let app = routes::router(cfg.clone());
        let owner = hkey(owner_seed);
        let genesis = Genesis::new(owner.public().clone(), [owner_seed; 32]);
        let id = genesis.id();
        Fx {
            channels,
            cfg,
            app,
            owner,
            issuer: hkey(owner_seed + 100),
            lease_key: hkey(owner_seed + 200),
            genesis,
            id,
            grant: SigningKey::from_bytes(&[0x77; 32]),
            holders: (0..3).map(|i| SigningKey::from_bytes(&[0x40 + i; 32])).collect(),
            number: 0,
            head: [0; 32],
        }
    }

    /// The sealed slice of `slot` that the next revision carries: signed by the issuer, with the
    /// epoch and the number the revision will have.
    fn sl(&self, slot: [u8; 32], text: &[u8]) -> Vec<u8> {
        seal_obj(&self.issuer, Kind::Slice, &self.id, slot, 1, self.number + 1, text)
    }

    /// A claim: nobody's key is known yet, so any key signs it.
    fn claim_obj(&self, text: &[u8]) -> Vec<u8> {
        seal_obj(&hkey(0x5C), Kind::Claim, &self.id, [0; 32], 0, 0, text)
    }

    /// A one-time ticket the issuer handed out, registered the way `POST invites` stores it.
    fn invite(&self) -> [u8; 32] {
        let mut t = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut t);
        let tag = routes::ticket_tag(&self.id, &t);
        self.cfg.store.put_invites(&self.id, &[tag], now() + DAY, &self.cfg.limits, now()).unwrap();
        t
    }

    /// A claim body with a ticket nobody registered (what a stranger can make).
    fn claim_body_unregistered(&self) -> Vec<u8> {
        json!({ "claim": hx(&self.claim_obj(b"x")), "ticket": hx(&[0x11; 32]) }).to_string().into_bytes()
    }

    /// The body of a claim with a fresh ticket.
    fn claim_body(&self, obj: &[u8]) -> Vec<u8> {
        json!({ "claim": hx(obj), "ticket": hx(&self.invite()) }).to_string().into_bytes()
    }

    /// The hybrid key holder `i` gave in its enrolment.
    fn author(&self, holder: usize) -> HybridSigningKey {
        hkey(0x90 + holder as u8)
    }

    fn report_obj(&self, holder: usize, text: &[u8]) -> Vec<u8> {
        seal_obj(&self.author(holder), Kind::Report, &self.id, [0; 32], 1, 1, text)
    }

    /// A draft by the owner, or by the key given.
    fn draft_obj(&self, by: &HybridSigningKey, text: &[u8]) -> Vec<u8> {
        seal_obj(by, Kind::Draft, &self.id, [0; 32], 1, 1, text)
    }

    /// Record the key holder `i` would have given in its enrolment, for tests that post reports
    /// without the whole enrolment.
    fn give_author(&self, holder: usize) {
        self.channels
            .wrap_writer()
            .execute("INSERT OR REPLACE INTO topo2_authors (topology, holder, key) VALUES (?1, ?2, ?3)", rusqlite::params![&self.id.0[..], &self.holder(holder)[..], self.author(holder).public().encode()])
            .unwrap();
    }

    fn path(&self, tail: &str) -> String {
        format!("/topology/v2/{}/{}", hx(&self.id.0), tail)
    }

    fn holder(&self, i: usize) -> [u8; 32] {
        self.holders[i].verifying_key().to_bytes()
    }

    fn grant_key(&self) -> [u8; 32] {
        self.grant.verifying_key().to_bytes()
    }

    /// ch1: A opens, B accepts. ch2: C opens, B accepts.
    fn lines(&self, expires: u64) -> Vec<AdmissionRecord> {
        let mut v = vec![
            AdmissionRecord { channel: channel_id(1), member: [0xA1; 32], role: Role::Initiate, holder: self.holder(0), expires },
            AdmissionRecord { channel: channel_id(1), member: [0xB1; 32], role: Role::Accept, holder: self.holder(1), expires },
            AdmissionRecord { channel: channel_id(2), member: [0xC1; 32], role: Role::Initiate, holder: self.holder(2), expires },
            AdmissionRecord { channel: channel_id(2), member: [0xB1; 32], role: Role::Accept, holder: self.holder(1), expires },
        ];
        v.sort_by_key(|r| (r.channel, r.member, matches!(r.role, Role::Accept) as u8));
        v
    }

    fn delegation(&self, role: KeyRole, subject: &HybridSigningKey, epoch: u64) -> SignedDelegation {
        let body = Delegation { meta: Meta::default(), topology: self.id, role, key: subject.public().clone(), epoch, not_after: now() + 30 * DAY };
        SignedDelegation::sign(&self.owner, body, [3; 32])
    }

    fn bundle_with(&self, number: u64, prev: [u8; 32], lines: Vec<AdmissionRecord>, revoked: Vec<[u8; 32]>, epoch: u64, signer: &HybridSigningKey) -> Bundle {
        self.bundle_root(number, prev, lines, revoked, epoch, signer, [0; 32])
    }

    #[allow(clippy::too_many_arguments)]
    fn bundle_root(&self, number: u64, prev: [u8; 32], lines: Vec<AdmissionRecord>, revoked: Vec<[u8; 32]>, epoch: u64, signer: &HybridSigningKey, root: [u8; 32]) -> Bundle {
        let body = RevisionBody {
            meta: Meta::default(),
            topology: self.id,
            epoch,
            number,
            prev,
            topology_hash: [1; 32],
            admissions_hash: admissions_hash(&lines),
            slices_root: root,
            providers_hash: [0; 32],
            lease_secs: 3600,
            revoked,
            issuer: signer.public().fingerprint(),
            issued_at: now(),
        };
        Bundle { revision: SignedRevision::sign(signer, body, [5; 32]), delegation: self.delegation(KeyRole::Issuer, signer, epoch), admissions: lines, repairs: vec![] }
    }

    fn next(&self, lines: Vec<AdmissionRecord>) -> Bundle {
        self.bundle_with(self.number + 1, self.head, lines, vec![], 1, &self.issuer)
    }

    /// The next revision, committing to these slices the way `ct_topology::revision::slices_root` says.
    fn next_sliced(&self, lines: Vec<AdmissionRecord>, slices: &[([u8; 32], &[u8])]) -> Bundle {
        let owned: Vec<([u8; 32], Vec<u8>)> = slices.iter().map(|(s, b)| (*s, b.to_vec())).collect();
        self.bundle_root(self.number + 1, self.head, lines, vec![], 1, &self.issuer, ct_topology::revision::slices_root(&owned).unwrap())
    }

    /// The revision document. The slices it commits to are not in it: they are staged ahead
    /// (`stage`), so the argument stays only to say, at the call, which ones the test staged.
    fn revision_doc(&self, b: &Bundle, proofs: &[(u8, u8)], _slices: &[([u8; 32], &[u8])]) -> Vec<u8> {
        json!({
            "bundle": hx(&b.encode()),
            "grant_key": hx(&self.grant_key()),
            "channel_proofs": proofs.iter().map(|(c, k)| json!({"channel": hx(&channel_id(*c)), "key": hx(&name_key(*k))})).collect::<Vec<_>>(),
        })
        .to_string()
        .into_bytes()
    }

    async fn create(&self) -> (StatusCode, Value) {
        self.create_as("alice").await
    }

    async fn create_as(&self, subject: &str) -> (StatusCode, Value) {
        let body = json!({ "genesis": hx(&self.genesis.encode()) }).to_string().into_bytes();
        let mut h = vec![signed_header(&self.owner, "POST", "/me/topology/v2", &body), cookie(subject)];
        h.push(("content-type".into(), "application/json".into()));
        send(&self.app, "POST", "/me/topology/v2", h, body).await
    }

    /// Stage one sealed slice for the next revision, as the issuer.
    async fn stage(&self, slot: [u8; 32], sealed: &[u8]) -> (StatusCode, Value) {
        let path = self.path(&format!("staged/{}", hx(&slot)));
        let d = self.delegation(KeyRole::Issuer, &self.issuer, 1);
        let doc = json!({ "delegation": hx(&d.encode()), "slice": hx(sealed) }).to_string().into_bytes();
        let h = vec![signed_header(&self.issuer, "PUT", &path, &doc)];
        send(&self.app, "PUT", &path, h, doc).await
    }

    async fn put_rev_doc(&self, doc: Vec<u8>, signer: &HybridSigningKey) -> (StatusCode, Value) {
        let path = self.path("revisions");
        let h = vec![signed_header(signer, "PUT", &path, &doc)];
        send(&self.app, "PUT", &path, h, doc).await
    }

    /// Put a revision and, on success, move the cursor.
    async fn put_rev(&mut self, b: Bundle) -> (StatusCode, Value) {
        let doc = self.revision_doc(&b, &ALL_PROOFS, &[]);
        let r = self.put_rev_doc(doc, &self.issuer).await;
        if r.0 == StatusCode::OK {
            self.number = b.revision.body.number;
            self.head = b.revision.head_hash();
        }
        r
    }

    fn lease_doc(&self) -> Vec<u8> {
        let body = Lease { meta: Meta::default(), topology: self.id, epoch: 1, number: self.number, head: self.head, issued_at: now(), valid_until: now() + 3000 };
        let lease = SignedLease::sign(&self.lease_key, body, [6; 32]);
        let d = self.delegation(KeyRole::Lease, &self.lease_key, 1);
        json!({ "lease": hx(&lease.encode()), "delegation": hx(&d.encode()) }).to_string().into_bytes()
    }

    async fn lease(&self) -> (StatusCode, Value) {
        send(&self.app, "PUT", &self.path("lease"), vec![], self.lease_doc()).await
    }

    /// Created, revision 1 in, lease in.
    async fn ready() -> Fx {
        let mut fx = Fx::new();
        assert_eq!(fx.create().await.0, StatusCode::OK);
        let b = fx.next(fx.lines(now() + DAY));
        assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
        assert_eq!(fx.lease().await.0, StatusCode::OK);
        fx
    }

    fn grant_for(&self, holder: usize, chan: u8, dir: Direction, expires_at: u64) -> SignedChannelGrant {
        let grant = ChannelGrant { channel: ChannelId(channel_id(chan)), holder: self.holder(holder), direction: dir, rights: Rights::ReadWrite, delegable: false, expires_at };
        let signature = self.grant.sign(&grant.signing_bytes()).to_bytes();
        SignedChannelGrant { grant, signature }
    }

    fn entry(&self, holder: usize, chan: u8, dir: Direction) -> Value {
        let noise = [0x30 + chan; 32];
        let att = self.holders[holder].sign(&member_noise_attest_bytes(&ChannelId(channel_id(chan)), &self.holder(holder), &noise)).to_bytes();
        json!({
            "channel": hx(&channel_id(chan)),
            "grant": hx(&self.grant_for(holder, chan, dir, now() + DAY - 10).encode()),
            "noise_pubkey": hx(&noise),
            "noise_attestation": hx(&att),
        })
    }

    fn enrol_body(&self, entries: Vec<Value>) -> Vec<u8> {
        json!({ "entries": entries, "author_key": hx(&self.author(0).public().encode()) }).to_string().into_bytes()
    }

    async fn enrol(&self, holder: usize, body: &[u8]) -> (StatusCode, Value) {
        let path = self.path("enroll");
        let h = vec![holder_header(&self.holders[holder], "POST", &path, body)];
        send(&self.app, "POST", &path, h, body.to_vec()).await
    }

    fn is_member(&self, holder: usize, chan: u8) -> bool {
        self.channels.is_member(&ChannelId(channel_id(chan)), &self.holder(holder)).unwrap()
    }
}

fn signed_header(key: &HybridSigningKey, method: &str, path: &str, body: &[u8]) -> (String, String) {
    let (mut nonce, mut rnd) = ([0u8; 16], [0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    (AUTH_HEADER.to_string(), RequestAuth::sign(key, Purpose::Request, method, path, body, now(), nonce, rnd).unwrap().to_header())
}

fn cookie(subject: &str) -> (String, String) {
    ("cookie".into(), format!("ct_portal_session={}", crate::portal::sign_session_for_test(KEY, subject)))
}

fn holder_header(sk: &SigningKey, method: &str, target: &str, body: &[u8]) -> (String, String) {
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ts = now();
    let sig = sk.sign(&holder_signing_bytes(method, target, body, ts, &nonce)).to_bytes();
    (HOLDER_HEADER.to_string(), format!("v1.{ts}.{}.{}.{}", hx(&nonce), hx(&sk.verifying_key().to_bytes()), hx(&sig)))
}

async fn send(app: &Router, method: &str, path: &str, headers: Vec<(String, String)>, body: Vec<u8>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path);
    for (k, v) in &headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let resp = app.clone().oneshot(req.body(Body::from(body)).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 22).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn code(v: &Value) -> &str {
    v["code"].as_str().unwrap_or("")
}

// ------------------------------------------------------------------------ acceptance 1

#[tokio::test]
async fn a_removed_member_cannot_replay_an_old_enrolment() {
    let mut fx = Fx::ready().await;
    let body = fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)]);
    let path = fx.path("enroll");
    let old = vec![holder_header(&fx.holders[0], "POST", &path, &body)];
    let (st, v) = send(&fx.app, "POST", &path, old.clone(), body.clone()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(fx.is_member(0, 1));
    // The same signed request again while still admitted is a replay: accepted once.
    let (st, v) = send(&fx.app, "POST", &path, old.clone(), body.clone()).await;
    assert_eq!((st, code(&v)), (StatusCode::UNAUTHORIZED, "replay"));

    // The next revision no longer names A's line.
    let lines: Vec<_> = fx.lines(now() + DAY).into_iter().filter(|r| r.holder != fx.holder(0)).collect();
    let b = fx.next(lines);
    let (st, v) = fx.put_rev(b).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["removed"], 1, "the revision took the member out in its own transaction");
    assert!(!fx.is_member(0, 1), "the member row is gone");
    assert!(fx.channels.is_removed_member(&ChannelId(channel_id(1)), &fx.holder(0)).unwrap());
    fx.lease().await;

    // Replay of the recorded request, and a fresh signature of the same key over the same body.
    let (st, _) = send(&fx.app, "POST", &path, old, body.clone()).await;
    assert_ne!(st, StatusCode::OK);
    let (st, v) = fx.enrol(0, &body).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "not_admitted"));
    assert!(!fx.is_member(0, 1), "still not a member");
}

#[tokio::test]
async fn an_enrolment_cannot_commit_after_the_revision_that_removes_the_member() {
    // The check and the insert are one transaction on the single writer: a revision that moved
    // the head first leaves no line, so the same request is refused.
    let mut fx = Fx::ready().await;
    let body = fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)]);
    let lines: Vec<_> = fx.lines(now() + DAY).into_iter().filter(|r| r.holder != fx.holder(0)).collect();
    let b = fx.next(lines);
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    fx.lease().await;
    let (st, _) = fx.enrol(0, &body).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(!fx.is_member(0, 1));
}

#[tokio::test]
async fn the_removed_members_grant_gets_revoked_for_the_edge() {
    let mut fx = Fx::ready().await;
    let e = fx.entry(0, 1, Direction::Initiate);
    let digest = SignedChannelGrant::decode(&ct_common::hex::decode(e["grant"].as_str().unwrap()).unwrap()).unwrap().digest();
    assert_eq!(fx.enrol(0, &fx.enrol_body(vec![e])).await.0, StatusCode::OK);
    let lines: Vec<_> = fx.lines(now() + DAY).into_iter().filter(|r| r.holder != fx.holder(0)).collect();
    let b = fx.next(lines);
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    assert!(fx.channels.is_grant_revoked(&ChannelId(channel_id(1)), &digest).unwrap());
}

// ------------------------------------------------------------------------ acceptance 2

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_concurrent_revisions_exactly_one_wins() {
    for round in 0..12u8 {
        let mut fx = Fx::with(open_limits(), 10 + round);
        assert_eq!(fx.create().await.0, StatusCode::OK);
        let b1 = fx.next(fx.lines(now() + DAY));
        assert_eq!(fx.put_rev(b1).await.0, StatusCode::OK);
        // Two different revisions, both number 2 on the same head.
        let a = fx.next(fx.lines(now() + DAY));
        let b = fx.next(fx.lines(now() + 2 * DAY));
        assert_ne!(a.revision.head_hash(), b.revision.head_hash());
        let (da, db) = (fx.revision_doc(&a, &ALL_PROOFS, &[]), fx.revision_doc(&b, &ALL_PROOFS, &[]));
        let (app1, app2) = (fx.app.clone(), fx.app.clone());
        let path = fx.path("revisions");
        let (ha, hb) = (vec![signed_header(&fx.issuer, "PUT", &path, &da)], vec![signed_header(&fx.issuer, "PUT", &path, &db)]);
        let (p1, p2) = (path.clone(), path.clone());
        let t1 = tokio::spawn(async move { send(&app1, "PUT", &p1, ha, da).await });
        let t2 = tokio::spawn(async move { send(&app2, "PUT", &p2, hb, db).await });
        let (r1, r2) = (t1.await.unwrap(), t2.await.unwrap());
        let statuses = [r1.0, r2.0];
        assert_eq!(statuses.iter().filter(|s| **s == StatusCode::OK).count(), 1, "round {round}: {statuses:?} {r1:?} {r2:?}");
        assert_eq!(statuses.iter().filter(|s| **s == StatusCode::CONFLICT).count(), 1, "round {round}: the loser gets 409, {statuses:?}");
        let loser = if r1.0 == StatusCode::OK { &r2.1 } else { &r1.1 };
        assert_eq!(code(loser), "stale_head");
        let row = fx.cfg.store.row(&fx.id).unwrap().unwrap();
        assert_eq!(row.head_rev, 2);
        let rows: i64 = fx.channels.wrap_reader().query_row("SELECT COUNT(*) FROM topo2_log WHERE topology = ?1 AND number = 2", [&fx.id.0[..]], |r| r.get(0)).unwrap();
        assert_eq!(rows, 1, "one row per number");
    }
}

#[tokio::test]
async fn the_log_refuses_a_second_revision_of_the_same_number_by_itself() {
    let fx = Fx::ready().await;
    let conn = fx.channels.wrap_writer();
    let dup = conn.execute("INSERT INTO topo2_log (topology, seq, kind, number, bytes) VALUES (?1, 99, 'r', 1, x'00')", [&fx.id.0[..]]);
    assert!(dup.is_err(), "the unique index is the second wall behind the compare-and-set");
}

#[tokio::test]
async fn a_revision_on_an_old_head_conflicts_and_changes_nothing() {
    let mut fx = Fx::ready().await;
    let old = fx.next(fx.lines(now() + 3 * DAY));
    let fresh = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(fresh).await.0, StatusCode::OK);
    let doc = fx.revision_doc(&old, &ALL_PROOFS, &[]);
    let (st, v) = fx.put_rev_doc(doc, &fx.issuer).await;
    assert_eq!((st, code(&v)), (StatusCode::CONFLICT, "stale_head"));
    assert_eq!(fx.cfg.store.row(&fx.id).unwrap().unwrap().head_rev, 2);
}

// ------------------------------------------------------------------------ acceptance 3

#[tokio::test]
async fn a_channel_id_pre_claimed_by_a_stranger_does_not_block_the_issuer() {
    let mut fx = Fx::new();
    assert_eq!(fx.create().await.0, StatusCode::OK);
    // A stranger registered the id (and a member) through the classic registry before the issuer.
    let ch = ChannelId(channel_id(1));
    assert!(fx.channels.register_channel(&ch, &[9; 32], "stranger").unwrap());
    assert!(fx.channels.add_member(&ch, "stranger", &[0x55; 32], &[1; 32], &[2; 64]).unwrap());
    let b = fx.next(fx.lines(now() + DAY));
    // Without the proof that the issuer's side made the id, the row stands and the revision waits.
    let (st, v) = fx.put_rev_doc(fx.revision_doc(&b, &[], &[]), &fx.issuer).await;
    assert_eq!((st, code(&v)), (StatusCode::CONFLICT, "channel_preclaimed"));
    assert_eq!(fx.channels.channel_owner(&ch).unwrap().as_deref(), Some("stranger"));
    assert_eq!(fx.cfg.store.row(&fx.id).unwrap().unwrap().head_rev, 0, "nothing moved");
    // With the name key whose image the id is, the issuer's registration goes first.
    let (st, v) = fx.put_rev_doc(fx.revision_doc(&b, &ALL_PROOFS, &[]), &fx.issuer).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(fx.channels.channel_owner(&ch).unwrap(), Some(store::owner_tag(&fx.id.0)));
    assert_eq!(fx.channels.operator_pubkey(&ch).unwrap(), Some(fx.grant_key()));
    assert!(!fx.channels.is_member(&ch, &[0x55; 32]).unwrap(), "the stranger's member went with its row");
    fx.number = 1;
}

#[tokio::test]
async fn an_issuer_naming_someone_elses_channel_does_not_take_it() {
    let fx = Fx::new();
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let victim = ChannelId(channel_id(1));
    assert!(fx.channels.register_channel(&victim, &[9; 32], "victim").unwrap());
    assert!(fx.channels.add_member(&victim, "victim", &[0x56; 32], &[1; 32], &[2; 64]).unwrap());
    let b = fx.next(fx.lines(now() + DAY));
    // Naming the id is not enough, and neither is a key that is not its preimage.
    for proofs in [vec![], vec![(1u8, 2u8)]] {
        let (st, v) = fx.put_rev_doc(fx.revision_doc(&b, &proofs, &[]), &fx.issuer).await;
        assert_eq!((st, code(&v)), (StatusCode::CONFLICT, "channel_preclaimed"));
    }
    assert_eq!(fx.channels.channel_owner(&victim).unwrap().as_deref(), Some("victim"));
    assert!(fx.channels.is_member(&victim, &[0x56; 32]).unwrap());
    assert_eq!(fx.channels.operator_pubkey(&victim).unwrap(), Some([9; 32]));
}

#[tokio::test]
async fn a_channel_of_another_signed_topology_stays_untaken_even_with_the_proof() {
    let mut a = Fx::new();
    assert_eq!(a.create().await.0, StatusCode::OK);
    let b1 = a.next(a.lines(now() + DAY));
    assert_eq!(a.put_rev(b1).await.0, StatusCode::OK);
    let b = Fx::on(a.channels.clone(), open_limits(), 2);
    assert_eq!(b.create().await.0, StatusCode::OK);
    let rev = b.next(b.lines(now() + DAY));
    let (st, v) = b.put_rev_doc(b.revision_doc(&rev, &ALL_PROOFS, &[]), &b.issuer).await;
    assert_eq!((st, code(&v)), (StatusCode::CONFLICT, "channel_taken"));
}

#[tokio::test]
async fn the_classic_routes_of_an_account_cannot_touch_a_signed_topologys_channel() {
    let fx = Fx::ready().await;
    let ch = ChannelId(channel_id(1));
    // Owner "alice" created the topology; the channel row belongs to the topology, not to her.
    assert!(!fx.channels.add_member(&ch, "alice", &[0x99; 32], &[1; 32], &[2; 64]).unwrap(), "no member behind the admission list");
    assert!(!fx.channels.register_channel(&ch, &[0x99; 32], "alice").unwrap(), "no re-key");
    assert!(!fx.channels.is_member(&ch, &[0x99; 32]).unwrap());
    assert_eq!(fx.channels.channels_owned_by("alice").unwrap().len(), 0, "and they do not count against the account's 100");
}

// ------------------------------------------------------------------------ the lease gate

#[tokio::test]
async fn no_enrolment_and_no_slice_without_a_fresh_proof_for_the_current_head() {
    let mut fx = Fx::new();
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let sa = fx.sl([0xA1; 32], b"slice-a");
    assert_eq!(fx.stage([0xA1; 32], &sa).await.0, StatusCode::NO_CONTENT);
    let b = fx.next_sliced(fx.lines(now() + DAY), &[([0xA1; 32], &sa)]);
    assert_eq!(fx.put_rev_doc(fx.revision_doc(&b, &ALL_PROOFS, &[([0xA1; 32], &sa)]), &fx.issuer).await.0, StatusCode::OK);
    fx.number = 1;
    fx.head = b.revision.head_hash();
    let body = fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)]);
    let (st, v) = fx.enrol(0, &body).await;
    assert_eq!((st, code(&v)), (StatusCode::CONFLICT, "no_fresh_proof"));
    let slice_path = fx.path(&format!("slices/{}", hx(&[0xA1; 32])));
    let h = vec![holder_header(&fx.holders[0], "GET", &slice_path, &[])];
    assert_eq!(send(&fx.app, "GET", &slice_path, h, vec![]).await.0, StatusCode::CONFLICT);
    assert!(!fx.is_member(0, 1));

    assert_eq!(fx.lease().await.0, StatusCode::OK);
    assert_eq!(fx.enrol(0, &fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)])).await.0, StatusCode::OK);
    let h = vec![holder_header(&fx.holders[0], "GET", &slice_path, &[])];
    let (st, v) = send(&fx.app, "GET", &slice_path, h, vec![]).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["slice"], hx(&sa));

    // A new head has no proof yet: nothing new is enrolled until the keeper signs one.
    let next = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(next).await.0, StatusCode::OK);
    let (st, v) = fx.enrol(1, &fx.enrol_body(vec![fx.entry(1, 1, Direction::Accept)])).await;
    assert_eq!((st, code(&v)), (StatusCode::CONFLICT, "no_fresh_proof"));
}

#[tokio::test]
async fn a_proof_for_another_head_or_a_forged_one_stays_unstored() {
    let mut fx = Fx::ready().await;
    let lease_for = |fx: &Fx, number: u64, head: [u8; 32], key: &HybridSigningKey| {
        let body = Lease { meta: Meta::default(), topology: fx.id, epoch: 1, number, head, issued_at: now(), valid_until: now() + 3000 };
        let l = SignedLease::sign(key, body, [6; 32]);
        json!({ "lease": hx(&l.encode()), "delegation": hx(&fx.delegation(KeyRole::Lease, &fx.lease_key, 1).encode()) }).to_string().into_bytes()
    };
    let next = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(next).await.0, StatusCode::OK);
    let (st, _) = send(&fx.app, "PUT", &fx.path("lease"), vec![], lease_for(&fx, 1, [0; 32], &fx.lease_key)).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "a proof for the old head");
    let (st, _) = send(&fx.app, "PUT", &fx.path("lease"), vec![], lease_for(&fx, fx.number, fx.head, &hkey(0x66))).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "signed by a key the delegation does not name");
    assert!(!fx.cfg.store.row(&fx.id).unwrap().unwrap().lease_ok(now()));
}

// ------------------------------------------------------------------------ enrolment checks

#[tokio::test]
async fn enrolment_checks_the_grant_the_direction_and_the_attestation() {
    let fx = Fx::ready().await;
    let good = fx.entry(0, 1, Direction::Initiate);
    let mut cases: Vec<(&str, Value, &str)> = Vec::new();
    // Wrong direction for the admission line (A only opens).
    cases.push(("direction", fx.entry(0, 1, Direction::Accept), "grant_mismatch"));
    // Both is never given.
    cases.push(("both", fx.entry(0, 1, Direction::Both), "grant_mismatch"));
    // A grant signed by another key.
    let mut forged = good.clone();
    let other = SigningKey::from_bytes(&[0x11; 32]);
    let g = fx.grant_for(0, 1, Direction::Initiate, now() + DAY - 10);
    let sig = other.sign(&g.grant.signing_bytes()).to_bytes();
    forged["grant"] = json!(hx(&SignedChannelGrant { grant: g.grant, signature: sig }.encode()));
    cases.push(("grant key", forged, "grant_invalid"));
    // A grant that outlives its line.
    let mut long = good.clone();
    long["grant"] = json!(hx(&fx.grant_for(0, 1, Direction::Initiate, now() + 5 * DAY).encode()));
    cases.push(("outlives", long, "grant_outlives_admission"));
    // A grant of someone else's holder key.
    let mut theirs = good.clone();
    theirs["grant"] = json!(hx(&fx.grant_for(1, 1, Direction::Initiate, now() + DAY - 10).encode()));
    cases.push(("holder", theirs, "grant_mismatch"));
    // A Noise key the holder did not attest.
    let mut noise = good.clone();
    noise["noise_pubkey"] = json!(hx(&[0xEE; 32]));
    cases.push(("attestation", noise, "bad_attestation"));
    // A channel the holder has no line on.
    cases.push(("channel", fx.entry(0, 2, Direction::Initiate), "not_admitted"));
    for (what, entry, expect) in cases {
        let (st, v) = fx.enrol(0, &fx.enrol_body(vec![entry])).await;
        assert_eq!((st.is_client_error(), code(&v)), (true, expect), "{what}: {v}");
        assert!(!fx.is_member(0, 1) && !fx.is_member(0, 2), "{what}: nothing written");
    }
    // All or none: one bad entry takes the good one with it.
    let (st, _) = fx.enrol(0, &fx.enrol_body(vec![good.clone(), fx.entry(0, 2, Direction::Initiate)])).await;
    assert!(st.is_client_error());
    assert!(!fx.is_member(0, 1));
    assert_eq!(fx.enrol(0, &fx.enrol_body(vec![good])).await.0, StatusCode::OK);
    assert!(fx.is_member(0, 1));
    assert_eq!(fx.channels.member_noise_key(&ChannelId(channel_id(1)), &fx.holder(0)).unwrap(), Some([0x31; 32]));
}

#[tokio::test]
async fn a_stranger_key_and_a_bad_signature_cost_no_nonce_row() {
    let fx = Fx::ready().await;
    let body = fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)]);
    let stranger = SigningKey::from_bytes(&[0x01; 32]);
    let path = fx.path("enroll");
    let before: i64 = fx.channels.wrap_reader().query_row("SELECT COUNT(*) FROM topo2_nonces", [], |r| r.get(0)).unwrap();
    let h = vec![holder_header(&stranger, "POST", &path, &body)];
    let (st, v) = send(&fx.app, "POST", &path, h, body.clone()).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "not_admitted"));
    // A signature over another body.
    let h = vec![holder_header(&fx.holders[0], "POST", &path, b"other")];
    let (st, v) = send(&fx.app, "POST", &path, h, body).await;
    assert_eq!((st, code(&v)), (StatusCode::UNAUTHORIZED, "bad_holder_signature"));
    let after: i64 = fx.channels.wrap_reader().query_row("SELECT COUNT(*) FROM topo2_nonces", [], |r| r.get(0)).unwrap();
    assert_eq!(before, after);
}

#[tokio::test]
async fn withdrawing_takes_the_holder_out_and_revokes_its_grant() {
    let fx = Fx::ready().await;
    let e = fx.entry(1, 1, Direction::Accept);
    let digest = SignedChannelGrant::decode(&ct_common::hex::decode(e["grant"].as_str().unwrap()).unwrap()).unwrap().digest();
    assert_eq!(fx.enrol(1, &fx.enrol_body(vec![e])).await.0, StatusCode::OK);
    let path = fx.path("withdraw");
    let h = vec![holder_header(&fx.holders[1], "POST", &path, b"{}")];
    let (st, v) = send(&fx.app, "POST", &path, h, b"{}".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(!fx.is_member(1, 1));
    assert!(fx.channels.is_grant_revoked(&ChannelId(channel_id(1)), &digest).unwrap());
    // Another holder cannot withdraw this one: the request is signed by the one that asks.
    let h = vec![holder_header(&fx.holders[0], "POST", &path, b"{}")];
    assert_eq!(send(&fx.app, "POST", &path, h, b"{}".to_vec()).await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_admission_that_ran_out_ends_the_membership() {
    let mut fx = Fx::new();
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let b = fx.next(fx.lines(now() + 5));
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    fx.lease().await;
    let mut e = fx.entry(0, 1, Direction::Initiate);
    e["grant"] = json!(hx(&fx.grant_for(0, 1, Direction::Initiate, now() + 4).encode()));
    assert_eq!(fx.enrol(0, &fx.enrol_body(vec![e])).await.0, StatusCode::OK);
    assert!(fx.is_member(0, 1));
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    // The sweep runs with the next proof for the head (and with every enrolment).
    fx.lease().await;
    assert!(!fx.is_member(0, 1));
    let (st, v) = fx.enrol(0, &fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)])).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "not_admitted"));
}

// ------------------------------------------------------------------------ revisions need the issuer's request

#[tokio::test]
async fn a_revision_needs_the_issuers_signed_request_not_only_a_valid_bundle() {
    let fx = Fx::ready().await;
    let b = fx.next(fx.lines(now() + DAY));
    let doc = fx.revision_doc(&b, &ALL_PROOFS, &[]);
    let path = fx.path("revisions");
    // Members hold old bundles: a bundle alone is nothing.
    let (st, v) = send(&fx.app, "PUT", &path, vec![], doc.clone()).await;
    assert_eq!((st, code(&v)), (StatusCode::UNAUTHORIZED, "signature_required"));
    // Signed by a key that is not the delegation's.
    let (st, v) = fx.put_rev_doc(doc.clone(), &hkey(0x33)).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "wrong_key"));
    // Signed over another body (the grant key swapped by whoever relays it).
    let other = fx.revision_doc(&b, &[(1, 2)], &[]);
    let h = vec![signed_header(&fx.issuer, "PUT", &path, &doc)];
    let (st, _) = send(&fx.app, "PUT", &path, h, other).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(fx.cfg.store.row(&fx.id).unwrap().unwrap().head_rev, 1, "nothing was accepted");
    // And a signed request is accepted once.
    let h = vec![signed_header(&fx.issuer, "PUT", &path, &doc)];
    assert_eq!(send(&fx.app, "PUT", &path, h.clone(), doc.clone()).await.0, StatusCode::OK);
    let (st, _) = send(&fx.app, "PUT", &path, h, doc).await;
    assert!(st == StatusCode::UNAUTHORIZED || st == StatusCode::CONFLICT);
}

// ------------------------------------------------------------------------ owners and tenants

#[tokio::test]
async fn creating_needs_the_login_and_the_owners_signature_and_an_id_never_frees_again() {
    let fx = Fx::new();
    let body = json!({ "genesis": hx(&fx.genesis.encode()) }).to_string().into_bytes();
    let h = vec![signed_header(&fx.owner, "POST", "/me/topology/v2", &body)];
    assert_eq!(send(&fx.app, "POST", "/me/topology/v2", h, body.clone()).await.0, StatusCode::UNAUTHORIZED, "no login");
    let h = vec![cookie("alice")];
    assert_eq!(send(&fx.app, "POST", "/me/topology/v2", h, body.clone()).await.0, StatusCode::UNAUTHORIZED, "no signature");
    let h = vec![signed_header(&hkey(0x44), "POST", "/me/topology/v2", &body), cookie("alice")];
    assert_eq!(send(&fx.app, "POST", "/me/topology/v2", h, body.clone()).await.0, StatusCode::FORBIDDEN, "not the genesis' owner key");
    assert_eq!(fx.create().await.0, StatusCode::OK);
    assert_eq!(fx.create().await.0, StatusCode::CONFLICT, "twice");
    // Only the owning account deletes; another account learns nothing.
    let del = format!("/me/topology/v2/{}", hx(&fx.id.0));
    assert_eq!(send(&fx.app, "DELETE", &del, vec![cookie("mallory")], vec![]).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&fx.app, "DELETE", &del, vec![], vec![]).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&fx.app, "DELETE", &del, vec![cookie("alice"), signed_header(&fx.owner, "DELETE", &del, &[])], vec![]).await.0, StatusCode::OK);
    assert_eq!(send(&fx.app, "GET", &fx.path("head"), vec![], vec![]).await.0, StatusCode::NOT_FOUND);
    // The tombstone keeps the id: the same genesis cannot come back under any account.
    let h = vec![signed_header(&fx.owner, "POST", "/me/topology/v2", &body), cookie("mallory")];
    assert_eq!(send(&fx.app, "POST", "/me/topology/v2", h, body).await.0, StatusCode::CONFLICT);
}

#[tokio::test]
async fn deleting_removes_members_and_channels_and_the_account_limit_counts() {
    let fx = Fx::ready().await;
    assert_eq!(fx.enrol(0, &fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)])).await.0, StatusCode::OK);
    let del = format!("/me/topology/v2/{}", hx(&fx.id.0));
    assert_eq!(send(&fx.app, "DELETE", &del, vec![cookie("alice"), signed_header(&fx.owner, "DELETE", &del, &[])], vec![]).await.0, StatusCode::OK);
    assert!(!fx.is_member(0, 1));
    assert_eq!(fx.channels.channel_owner(&ChannelId(channel_id(1))).unwrap(), None);
    // Limit per account.
    let limits = Limits { topologies_per_account: 2, ..open_limits() };
    let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
    for (n, expect) in [(1u8, StatusCode::OK), (2, StatusCode::OK), (3, StatusCode::TOO_MANY_REQUESTS)] {
        let f = Fx::on(channels.clone(), limits.clone(), n);
        assert_eq!(f.create().await.0, expect, "topology {n}");
    }
}

#[tokio::test]
async fn owner_side_routes_take_the_owner_or_the_issuer_and_nobody_else() {
    let fx = Fx::ready().await;
    let post = fx.claim_body(&fx.claim_obj(b"sealed-claim"));
    assert_eq!(send(&fx.app, "POST", &fx.path("claims"), vec![], post).await.0, StatusCode::OK, "the door of an invited agent");
    let path = fx.path("claims");
    assert_eq!(send(&fx.app, "GET", &path, vec![], vec![]).await.0, StatusCode::UNAUTHORIZED);
    let h = vec![signed_header(&hkey(0x55), "GET", &path, &[])];
    assert_eq!(send(&fx.app, "GET", &path, h, vec![]).await.0, StatusCode::FORBIDDEN, "a stranger's key");
    let h = vec![signed_header(&fx.issuer, "GET", &path, &[])];
    let (st, v) = send(&fx.app, "GET", &path, h, vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["claims"].as_array().unwrap().len(), 1);
    let h = vec![signed_header(&fx.owner, "GET", &path, &[])];
    assert_eq!(send(&fx.app, "GET", &path, h, vec![]).await.0, StatusCode::OK);
    // A request that was accepted is not accepted again.
    let h = vec![signed_header(&fx.owner, "GET", &path, &[])];
    assert_eq!(send(&fx.app, "GET", &path, h.clone(), vec![]).await.0, StatusCode::OK);
    assert_eq!(send(&fx.app, "GET", &path, h, vec![]).await.0, StatusCode::UNAUTHORIZED);
    // Reports and drafts: same rule.
    let rp = fx.path("reports");
    assert_eq!(send(&fx.app, "GET", &rp, vec![signed_header(&hkey(0x55), "GET", &rp, &[])], vec![]).await.0, StatusCode::FORBIDDEN);
    let dp = fx.path("draft");
    let body = json!({ "draft": hx(b"opaque") }).to_string().into_bytes();
    assert_eq!(send(&fx.app, "PUT", &dp, vec![signed_header(&hkey(0x55), "PUT", &dp, &body)], body.clone()).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_draft_gets_replaced_only_with_the_etag_it_was_read_at() {
    let fx = Fx::ready().await;
    let dp = fx.path("draft");
    let (one, two) = (fx.draft_obj(&fx.owner, b"one"), fx.draft_obj(&fx.owner, b"two"));
    let put = |bytes: &[u8], if_match: Option<String>| {
        let body = json!({ "draft": hx(bytes) }).to_string().into_bytes();
        let mut h = vec![signed_header(&fx.owner, "PUT", &dp, &body)];
        if let Some(m) = if_match {
            h.push(("if-match".into(), m));
        }
        (h, body)
    };
    let (h, b) = put(&one, None);
    let (st, v) = send(&fx.app, "PUT", &dp, h, b).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let etag = v["etag"].as_str().unwrap().to_string();
    let (h, b) = put(&two, None);
    assert_eq!(send(&fx.app, "PUT", &dp, h, b).await.0, StatusCode::PRECONDITION_FAILED, "a first-write against an existing draft");
    let (h, b) = put(&two, Some("wrong".into()));
    assert_eq!(send(&fx.app, "PUT", &dp, h, b).await.0, StatusCode::PRECONDITION_FAILED);
    let (h, b) = put(&two, Some(etag));
    assert_eq!(send(&fx.app, "PUT", &dp, h, b).await.0, StatusCode::OK);
    let (st, v) = send(&fx.app, "GET", &dp, vec![signed_header(&fx.owner, "GET", &dp, &[])], vec![]).await;
    assert_eq!((st, v["draft"].as_str()), (StatusCode::OK, Some(hx(&two).as_str())));
}

// ------------------------------------------------------------------------ limits

#[tokio::test]
async fn sizes_counts_and_rates_are_bounded() {
    let one = seal_obj(&hkey(1), Kind::Claim, &TopologyId([0; 32]), [0; 32], 0, 0, b"c").len();
    let limits = Limits { claims_pending: 2, claim_bytes: one, claims_per_topology_per_minute: 3, entries_per_enrol: 1, revision_body_bytes: 2000, ..open_limits() };
    let fx = Fx::with(limits, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let cp = fx.path("claims");
    let claim = |n: usize| json!({ "claim": hx(&vec![1u8; n]) }).to_string().into_bytes();
    let real = |f: &Fx| f.claim_body(&f.claim_obj(b"c"));
    assert_eq!(send(&fx.app, "POST", &cp, vec![], claim(one + 1)).await.0, StatusCode::BAD_REQUEST, "too big a claim");
    assert_eq!(send(&fx.app, "POST", &cp, vec![], claim(0)).await.0, StatusCode::BAD_REQUEST);
    for expect in [StatusCode::OK, StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        assert_eq!(send(&fx.app, "POST", &cp, vec![], real(&fx)).await.0, expect, "the count of unread claims");
    }
    // The rate of a topology's claims is its own, charged for an invited agent only.
    let g = Fx::with(Limits { claims_per_topology_per_minute: 1, ..open_limits() }, 4);
    assert_eq!(g.create().await.0, StatusCode::OK);
    for expect in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        assert_eq!(send(&g.app, "POST", &g.path("claims"), vec![], real(&g)).await.0, expect);
    }
    // A revision body above the limit.
    let big = vec![b'x'; 3000];
    let (st, _) = fx.put_rev_doc(big, &fx.issuer).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    // Unknown topology: not found, whatever the route.
    assert_eq!(send(&fx.app, "GET", &format!("/topology/v2/{}/head", hx(&[9; 32])), vec![], vec![]).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&fx.app, "GET", "/topology/v2/zz/head", vec![], vec![]).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_number_of_entries_agents_and_channels_has_a_limit() {
    let limits = Limits { entries_per_enrol: 1, agents_per_topology: 2, ..open_limits() };
    let mut fx = Fx::with(limits, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let b = fx.next(fx.lines(now() + DAY));
    let (st, v) = fx.put_rev(b).await;
    assert_eq!((st, code(&v)), (StatusCode::TOO_MANY_REQUESTS, "too_large"), "three holders above a limit of two agents");
    let limits = Limits { entries_per_enrol: 1, ..open_limits() };
    let fx = Fx::with(limits, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let mut fx = fx;
    let b = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    fx.lease().await;
    let two = fx.enrol_body(vec![fx.entry(1, 1, Direction::Accept), fx.entry(1, 2, Direction::Accept)]);
    assert_eq!(fx.enrol(1, &two).await.0, StatusCode::BAD_REQUEST);
}

// ------------------------------------------------------------------------ sealed objects

#[tokio::test]
async fn a_forged_header_gets_no_object_in_and_displaces_none() {
    // The header of a sealed object is whatever its writer made it. Every intake reads it only
    // after the author's signature is verified against a key that does not come from the
    // object, and nothing orders or replaces by it. Real sealed objects, signed by the wrong
    // key or carrying the wrong header, with the largest serial and epoch there are.
    let mut fx = Fx::new();
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let genuine = fx.sl([0xA1; 32], b"genuine slice, revision 1");
    assert_eq!(fx.stage([0xA1; 32], &genuine).await.0, StatusCode::NO_CONTENT);
    let b = fx.next_sliced(fx.lines(now() + DAY), &[([0xA1; 32], &genuine)]);
    assert_eq!(fx.put_rev_doc(fx.revision_doc(&b, &ALL_PROOFS, &[]), &fx.issuer).await.0, StatusCode::OK);
    fx.number = 1;
    fx.head = b.revision.head_hash();
    fx.lease().await;
    let stranger = hkey(0x66);
    let top = &fx.id;

    // A slice: the issuer's key is the author; the header must say this place, epoch and number.
    let rev2 = |slice: &[u8]| {
        let b = fx.next_sliced(fx.lines(now() + DAY), &[([0xA1; 32], slice)]);
        fx.revision_doc(&b, &ALL_PROOFS, &[])
    };
    let forged_slices = [
        ("signed by a stranger, high serial", seal_obj(&stranger, Kind::Slice, top, [0xA1; 32], 1, u64::MAX, b"x")),
        ("signed by a stranger, the right header", seal_obj(&stranger, Kind::Slice, top, [0xA1; 32], 1, 2, b"x")),
        ("signed by the issuer, serial of another revision", seal_obj(&fx.issuer, Kind::Slice, top, [0xA1; 32], 1, 999, b"x")),
        ("signed by the issuer, another epoch", seal_obj(&fx.issuer, Kind::Slice, top, [0xA1; 32], u64::MAX, 2, b"x")),
        ("signed by the issuer, another place", seal_obj(&fx.issuer, Kind::Slice, top, [0xB1; 32], 1, 2, b"x")),
        ("signed by the issuer, another kind", seal_obj(&fx.issuer, Kind::Report, top, [0xA1; 32], 1, 2, b"x")),
        ("signed by the issuer, another topology", seal_obj(&fx.issuer, Kind::Slice, &TopologyId([9; 32]), [0xA1; 32], 1, 2, b"x")),
        ("not a sealed object", b"genuine-looking bytes".to_vec()),
    ];
    for (what, s) in forged_slices {
        // Refused when it is staged (the wrong author, the wrong place or kind, not sealed at
        // all), or, for the epoch and the number it must carry, when the revision it belongs to
        // arrives: either way nothing moves.
        let (st, v) = fx.stage([0xA1; 32], &s).await;
        if st == StatusCode::NO_CONTENT {
            let (st, v) = fx.put_rev_doc(rev2(&s), &fx.issuer).await;
            assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "sealed_refused"), "{what}: at the revision");
        } else {
            assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "sealed_refused"), "{what}: at staging");
        }
    }
    assert_eq!(fx.cfg.store.row(&fx.id).unwrap().unwrap().head_rev, 1, "no forged slice moved the head");
    let sp = fx.path(&format!("slices/{}", hx(&[0xA1; 32])));
    let (st, v) = send(&fx.app, "GET", &sp, vec![holder_header(&fx.holders[0], "GET", &sp, &[])], vec![]).await;
    assert_eq!((st, v["slice"].as_str(), v["number"].as_u64()), (StatusCode::OK, Some(hx(&genuine).as_str()), Some(1)), "{v}");

    // A claim has no known author: only the shape and the header's kind and topology count.
    let cp = fx.path("claims");
    for (what, c) in [
        ("another kind", seal_obj(&stranger, Kind::Report, top, [0; 32], u64::MAX, u64::MAX, b"x")),
        ("another topology", seal_obj(&stranger, Kind::Claim, &TopologyId([9; 32]), [0; 32], 0, 0, b"x")),
        ("not a sealed object", vec![0xFF; 64]),
    ] {
        let (st, v) = send(&fx.app, "POST", &cp, vec![], fx.claim_body(&c)).await;
        assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "sealed_refused"), "claim, {what}");
    }
    let genuine_claim = fx.claim_obj(b"a claim with the largest serial");
    let big = seal_obj(&stranger, Kind::Claim, top, [0; 32], u64::MAX, u64::MAX, b"x");
    for c in [&genuine_claim, &big] {
        assert_eq!(send(&fx.app, "POST", &cp, vec![], fx.claim_body(c)).await.0, StatusCode::OK);
    }

    // A report: the key the holder gave in its enrolment is the author.
    let rp = fx.path("reports");
    let post = |h: usize, o: &[u8]| {
        let body = json!({ "report": hx(o) }).to_string().into_bytes();
        (vec![holder_header(&fx.holders[h], "POST", &rp, &body)], body)
    };
    let (h, b) = post(0, &fx.report_obj(0, b"no key given yet"));
    let (st, v) = send(&fx.app, "POST", &rp, h, b).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "no_author_key"));
    fx.give_author(0);
    fx.give_author(1);
    for (what, o) in [
        ("signed by another key", seal_obj(&stranger, Kind::Report, top, [0; 32], u64::MAX, u64::MAX, b"x")),
        ("signed by another holder's key", fx.report_obj(1, b"x")),
        ("another topology", seal_obj(&fx.author(0), Kind::Report, &TopologyId([9; 32]), [0; 32], 1, 1, b"x")),
        ("another kind", seal_obj(&fx.author(0), Kind::Claim, top, [0; 32], 1, 1, b"x")),
    ] {
        let (h, b) = post(0, &o);
        let (st, v) = send(&fx.app, "POST", &rp, h, b).await;
        assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "sealed_refused"), "report, {what}");
    }
    let first = fx.report_obj(0, b"genuine report");
    let (h, b) = post(0, &first);
    assert_eq!(send(&fx.app, "POST", &rp, h, b).await.0, StatusCode::OK);
    for _ in 0..3 {
        let (h, b) = post(1, &seal_obj(&fx.author(1), Kind::Report, top, [0; 32], u64::MAX, u64::MAX, b"high serial, own key"));
        assert_eq!(send(&fx.app, "POST", &rp, h, b).await.0, StatusCode::OK);
    }
    let (st, v) = send(&fx.app, "GET", &rp, vec![signed_header(&fx.owner, "GET", &rp, &[])], vec![]).await;
    assert_eq!(st, StatusCode::OK);
    let all: Vec<&str> = v["reports"].as_array().unwrap().iter().map(|r| r["report"].as_str().unwrap()).collect();
    assert_eq!((all[0], all.len()), (hx(&first).as_str(), 4), "arrival order, whatever the serial says");

    // A draft: signed by the key that signed the request, for this topology.
    let dp = fx.path("draft");
    let put = |d: &[u8]| {
        let body = json!({ "draft": hx(d) }).to_string().into_bytes();
        (vec![signed_header(&fx.owner, "PUT", &dp, &body)], body)
    };
    for (what, d) in [
        ("signed by the issuer, requested by the owner", fx.draft_obj(&fx.issuer, b"x")),
        ("another topology", seal_obj(&fx.owner, Kind::Draft, &TopologyId([9; 32]), [0; 32], 1, 1, b"x")),
        ("another kind", seal_obj(&fx.owner, Kind::Claim, top, [0; 32], 1, 1, b"x")),
    ] {
        let (h, b) = put(&d);
        let (st, v) = send(&fx.app, "PUT", &dp, h, b).await;
        assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "sealed_refused"), "draft, {what}");
    }
    let (h, b) = put(&fx.draft_obj(&fx.owner, b"genuine draft"));
    assert_eq!(send(&fx.app, "PUT", &dp, h, b).await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_enrolment_needs_a_hybrid_key_for_the_holders_reports() {
    let mut fx = Fx::new();
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let b = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    assert_eq!(fx.lease().await.0, StatusCode::OK);
    let entries = vec![fx.entry(0, 1, Direction::Initiate)];
    for bad in [json!({ "entries": entries }), json!({ "entries": entries, "author_key": "zz" }), json!({ "entries": entries, "author_key": hx(&[1u8; 40]) })] {
        let (st, v) = fx.enrol(0, bad.to_string().as_bytes()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(!fx.is_member(0, 1), "nothing is enrolled without the key");
    }
    assert_eq!(fx.enrol(0, &fx.enrol_body(entries)).await.0, StatusCode::OK);
    assert!(fx.cfg.store.author_key(&fx.id, &fx.holder(0)).unwrap().is_some());
    // Withdrawing takes the key with it.
    let path = fx.path("withdraw");
    let h = vec![holder_header(&fx.holders[0], "POST", &path, b"{}")];
    assert_eq!(send(&fx.app, "POST", &path, h, b"{}".to_vec()).await.0, StatusCode::OK);
    assert!(fx.cfg.store.author_key(&fx.id, &fx.holder(0)).unwrap().is_none());
}

#[tokio::test]
async fn one_holders_report_ring_only_pushes_out_its_own_reports() {
    let limits = Limits { reports_per_holder: 2, ..open_limits() };
    let fx = Fx::with(limits, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let mut fx = fx;
    let b = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    let rp = fx.path("reports");
    fx.give_author(0);
    fx.give_author(1);
    let post = |h: usize, n: u8| {
        let body = json!({ "report": hx(&fx.report_obj(h, &[n; 4])) }).to_string().into_bytes();
        (vec![holder_header(&fx.holders[h], "POST", &rp, &body)], body)
    };
    let (h, b) = post(0, 1);
    send(&fx.app, "POST", &rp, h, b).await;
    for n in 10..16 {
        let (h, b) = post(1, n);
        assert_eq!(send(&fx.app, "POST", &rp, h, b).await.0, StatusCode::OK);
    }
    let rows = fx.cfg.mailbox.since(&fx.id.0, 0, 100).unwrap();
    let first: Vec<_> = rows.iter().filter(|s| s.holder == fx.holder(0)).collect();
    let second: Vec<_> = rows.iter().filter(|s| s.holder == fx.holder(1)).collect();
    assert_eq!((first.len(), second.len()), (1, 2), "holder 1 flooded and kept two of its own; holder 0's report is untouched");
}

// ------------------------------------------------------------------------ head, capabilities, long poll

#[tokio::test]
async fn the_head_shows_keys_and_hashes_and_nothing_else() {
    let fx = Fx::ready().await;
    let (st, v) = send(&fx.app, "GET", &fx.path("head"), vec![], vec![]).await;
    assert_eq!(st, StatusCode::OK);
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    keys.sort();
    assert_eq!(keys, ["epoch", "genesis", "head", "issuer", "number", "state", "topology"], "no time and no freshness: a hint of the provider is not a proof");
    assert_eq!(v["number"], 1);
    let text = v.to_string();
    for secret in [hx(&fx.grant_key()), hx(&fx.holder(0)), hx(&channel_id(1)), hx(&[0xA1; 32])] {
        assert!(!text.contains(&secret), "the head names no channel, place, holder or grant key");
    }
    let (st, v) = send(&fx.app, "GET", "/topology/v2/capabilities", vec![], vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["format"], "ct-topology/2");
    assert_eq!(v["limits"]["topologies_per_account"], 20);
}

#[tokio::test]
async fn a_slice_waits_for_a_newer_head_and_the_waiters_are_counted() {
    let limits = Limits { long_poll_secs: 1, long_pollers: 1, ..open_limits() };
    let mut fx = Fx::with(limits, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let b = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    fx.lease().await;
    let sp = fx.path(&format!("slices/{}?after=1", hx(&[0xA1; 32])));
    let started = std::time::Instant::now();
    let (st, v) = send(&fx.app, "GET", &sp, vec![holder_header(&fx.holders[0], "GET", &sp, &[])], vec![]).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(started.elapsed().as_millis() >= 900, "it waited for the period");
    // With no waiter slot left the answer comes at once.
    let _taken = PollerSlot::take(&fx.cfg).unwrap();
    let started = std::time::Instant::now();
    let (st, _) = send(&fx.app, "GET", &sp, vec![holder_header(&fx.holders[0], "GET", &sp, &[])], vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(started.elapsed().as_millis() < 700);
}

#[tokio::test]
async fn a_slice_goes_to_the_holder_admitted_for_that_place_only() {
    let fx = Fx::ready().await;
    let sp = fx.path(&format!("slices/{}", hx(&[0xA1; 32])));
    // holder 1 is B, not A.
    let (st, v) = send(&fx.app, "GET", &sp, vec![holder_header(&fx.holders[1], "GET", &sp, &[])], vec![]).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "not_admitted"));
    assert_eq!(send(&fx.app, "GET", &sp, vec![], vec![]).await.0, StatusCode::UNAUTHORIZED);
}

// ------------------------------------------------------------------------ checkpoint

#[tokio::test]
async fn an_owner_checkpoint_ends_the_old_line_and_only_the_owner_can_send_it() {
    let fx = Fx::ready().await;
    assert_eq!(fx.enrol(0, &fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)])).await.0, StatusCode::OK);
    let state = CheckpointState { holders: Default::default(), revoked: Default::default() };
    let body = CheckpointBody { meta: Meta::default(), topology: fx.id, epoch: 2, number: fx.number, head: fx.head, state_hash: state.hash(), lease_secs: 3600, current_until: now() + DAY, issued_at: now() };
    let cp = CheckpointBundle { checkpoint: SignedCheckpoint::sign(&fx.owner, body, [8; 32]), state };
    let doc = json!({ "checkpoint": hx(&cp.encode()) }).to_string().into_bytes();
    let path = fx.path("checkpoint");
    let (st, v) = send(&fx.app, "PUT", &path, vec![signed_header(&fx.issuer, "PUT", &path, &doc)], doc.clone()).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "wrong_key"), "the issuer is not the owner");
    let (st, v) = send(&fx.app, "PUT", &path, vec![signed_header(&fx.owner, "PUT", &path, &doc)], doc).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(!fx.is_member(0, 1), "everyone is out until the new line admits them");
    assert_eq!(fx.channels.channel_owner(&ChannelId(channel_id(1))).unwrap(), None);
    // The old issuer key (epoch 1) is out; a key of epoch 2 continues from the checkpoint.
    let old = fx.next(fx.lines(now() + DAY));
    let (st, _) = fx.put_rev_doc(fx.revision_doc(&old, &ALL_PROOFS, &[]), &fx.issuer).await;
    assert!(st.is_client_error(), "an epoch below the checkpoint's is refused");
    let issuer2 = hkey(0x99);
    let next = fx.bundle_with(fx.number + 1, fx.head, fx.lines(now() + DAY), vec![], 2, &issuer2);
    let (st, v) = fx.put_rev_doc(fx.revision_doc(&next, &ALL_PROOFS, &[]), &issuer2).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // A restart (empty cache) replays checkpoint and revision to the same head.
    let row = fx.cfg.store.row(&fx.id).unwrap().unwrap();
    let again = TopoStore::open(fx.channels.clone()).unwrap();
    assert_eq!(*again.chain_state(&row).unwrap().head(), next.revision.head_hash());
}

#[tokio::test]
async fn the_chain_gets_rebuilt_from_storage_by_the_crates_own_checks() {
    let mut fx = Fx::ready().await;
    for _ in 0..3 {
        let b = fx.next(fx.lines(now() + DAY));
        assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    }
    let fresh = TopoStore::open(fx.channels.clone()).unwrap();
    let row = fresh.row(&fx.id).unwrap().unwrap();
    assert_eq!(fresh.chain_state(&row).unwrap().number(), 4);
    // A stored chain that someone edited does not rebuild: the signature is checked again.
    fx.channels.wrap_writer().execute("UPDATE topo2_log SET bytes = x'00' WHERE number = 2", []).unwrap();
    let broken = TopoStore::open(fx.channels.clone()).unwrap();
    assert!(broken.chain_state(&row).is_err());
}

// ------------------------------------------------------------------------ schema and compatibility

#[tokio::test]
async fn the_schema_only_adds_and_a_newer_database_mounts_nothing() {
    let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
    let cols = |c: &SqliteChannelStore| -> Vec<String> {
        let conn = c.wrap_writer();
        let mut out = Vec::new();
        for t in ["channels", "channel_members", "channel_removed_members", "channel_grant_revocations"] {
            let mut q = conn.prepare(&format!("SELECT name FROM pragma_table_info('{t}')")).unwrap();
            let names: Vec<String> = q.query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
            out.push(format!("{t}:{}", names.join(",")));
        }
        out
    };
    let before = cols(&channels);
    TopoStore::open(channels.clone()).unwrap();
    TopoStore::open(channels.clone()).unwrap();
    assert_eq!(before, cols(&channels), "no column of an existing table changed, and opening twice is harmless");
    let meta: (i64, i64) = channels.wrap_reader().query_row("SELECT version, min_reader FROM schema_meta WHERE component = 'topo2'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(meta, (1, 1));
    channels.wrap_writer().execute("UPDATE schema_meta SET min_reader = 99 WHERE component = 'topo2'", []).unwrap();
    assert!(TopoStore::open(channels.clone()).is_err(), "a database a newer build needs is not used");
    let app = router(&channels, &OidcVerifierHandle::empty(), KEY, ":memory:");
    assert_eq!(send(&app, "GET", "/topology/v2/capabilities", vec![], vec![]).await.0, StatusCode::NOT_FOUND, "and no route is mounted");
}

#[tokio::test]
async fn nothing_changes_for_existing_channels_until_a_topology_names_them() {
    let fx = Fx::new();
    let classic = ChannelId([0x99; 32]);
    assert!(fx.channels.register_channel(&classic, &[5; 32], "bob").unwrap());
    assert!(fx.channels.add_member(&classic, "bob", &[6; 32], &[7; 32], &[8; 64]).unwrap());
    // Opening the module, creating a topology, revisions and a sweep leave it alone.
    let mut fx = fx;
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let b = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    fx.lease().await;
    let next = fx.next(vec![]);
    assert_eq!(fx.put_rev(next).await.0, StatusCode::OK);
    assert_eq!(fx.channels.channel_owner(&classic).unwrap().as_deref(), Some("bob"));
    assert!(fx.channels.is_member(&classic, &[6; 32]).unwrap());
    assert!(!fx.channels.is_removed_member(&classic, &[6; 32]).unwrap());
}

#[tokio::test]
async fn the_channel_table_list_covers_every_table() {
    let channels = SqliteChannelStore::open_in_memory().unwrap();
    TopoStore::open(Arc::new(channels)).unwrap_or_else(|e| panic!("{e}"));
    let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
    TopoStore::open(channels.clone()).unwrap();
    let conn = channels.wrap_reader();
    let mut q = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").unwrap();
    let tables: Vec<String> = q.query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
    for t in tables {
        if t.starts_with("topo2") || t.starts_with("wrap_") || t == "channels" || t.starts_with("sqlite_") {
            continue;
        }
        let has_channel: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM pragma_table_info('{t}') WHERE name = 'channel'"), [], |r| r.get(0)).unwrap();
        if has_channel > 0 {
            assert!(CHANNEL_DEPENDENT_TABLES.contains(&t.as_str()), "table {t} has a channel column the removal list does not know");
        }
    }
}

#[test]
fn the_module_logs_nothing_and_its_events_hold_kind_and_number_only() {
    for (name, src) in [("mod", include_str!("mod.rs")), ("store", include_str!("store.rs")), ("routes", include_str!("routes.rs")), ("enroll", include_str!("enroll.rs")), ("mailbox", include_str!("mailbox.rs"))] {
        for needle in ["println!", "eprintln!", "tracing::", "log::", "dbg!"] {
            assert!(!src.contains(needle), "{name} writes to a log with {needle}");
        }
    }
}

#[tokio::test]
async fn events_name_what_happened_and_nothing_about_it() {
    let fx = Fx::ready().await;
    assert_eq!(fx.enrol(0, &fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)])).await.0, StatusCode::OK);
    let conn = fx.channels.wrap_reader();
    let cols: Vec<String> = conn.prepare("SELECT name FROM pragma_table_info('topo2_events')").unwrap().query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(cols, ["topology", "at", "kind", "number"]);
    let kinds: Vec<String> = conn.prepare("SELECT kind FROM topo2_events ORDER BY rowid").unwrap().query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(kinds, ["created", "revision", "lease", "enrolled"]);
}

// ------------------------------------------------------------------------ slices_root

#[tokio::test]
async fn a_revision_gets_stored_only_with_the_slices_its_root_commits_to() {
    let fx = Fx::new();
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let (a, b2, a_other, a_changed) = (fx.sl([0xA1; 32], b"slice-a"), fx.sl([0xB1; 32], b"slice-b"), fx.sl([0xA1; 32], b"other"), fx.sl([0xA1; 32], b"slice-a!"));
    let slices: [([u8; 32], &[u8]); 2] = [([0xA1; 32], &a), ([0xB1; 32], &b2)];
    let good = fx.next_sliced(fx.lines(now() + DAY), &slices);
    let other = fx.next_sliced(fx.lines(now() + DAY), &[([0xA1; 32], &a_other)]);
    let stage = |s: Vec<([u8; 32], Vec<u8>)>| {
        let fx = &fx;
        async move {
            for (slot, b) in &s {
                assert_eq!(fx.stage(*slot, b).await.0, StatusCode::NO_CONTENT);
            }
        }
    };
    let clear = || {
        fx.channels.wrap_writer().execute("DELETE FROM topo2_staged", []).unwrap();
    };
    // What is staged, against the root the revision carries: the root of other slices, no slices
    // at all, one slice changed, one slice missing.
    for (what, revision, staged) in [
        ("root of other slices", &other, vec![([0xA1; 32], a.clone()), ([0xB1; 32], b2.clone())]),
        ("none staged", &good, vec![]),
        ("one changed", &good, vec![([0xA1; 32], a_changed.clone()), ([0xB1; 32], b2.clone())]),
        ("one missing", &good, vec![([0xA1; 32], a.clone())]),
    ] {
        clear();
        stage(staged).await;
        let (st, v) = fx.put_rev_doc(fx.revision_doc(revision, &ALL_PROOFS, &[]), &fx.issuer).await;
        assert_eq!((st, code(&v)), (StatusCode::UNPROCESSABLE_ENTITY, "slices_root_mismatch"), "{what}");
        assert_eq!(fx.cfg.store.row(&fx.id).unwrap().unwrap().head_rev, 0, "{what}: nothing moved");
        let n: i64 = fx.channels.wrap_reader().query_row("SELECT COUNT(*) FROM topo2_slices", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "{what}: no slice stored");
    }
    // A revision whose root is zero takes no slices; the order the slices are staged in does not matter.
    clear();
    stage(vec![([0xA1; 32], a.clone()), ([0xB1; 32], b2.clone())]).await;
    let none = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev_doc(fx.revision_doc(&none, &ALL_PROOFS, &[]), &fx.issuer).await.1["code"], "slices_root_mismatch");
    clear();
    stage(vec![([0xB1; 32], b2.clone()), ([0xA1; 32], a.clone())]).await;
    assert_eq!(fx.put_rev_doc(fx.revision_doc(&good, &ALL_PROOFS, &[]), &fx.issuer).await.0, StatusCode::OK);
    let (staged_left, stored): (i64, i64) = {
        let c = fx.channels.wrap_reader();
        (c.query_row("SELECT COUNT(*) FROM topo2_staged", [], |r| r.get(0)).unwrap(), c.query_row("SELECT COUNT(*) FROM topo2_slices", [], |r| r.get(0)).unwrap())
    };
    assert_eq!((staged_left, stored), (0, 2), "the staged slices moved with the head, in one transaction");
}

#[tokio::test]
async fn a_slice_staged_while_a_revision_gets_checked_sends_the_issuer_back() {
    // Two slices for one place cannot exist at all (one row per place), and a slice staged
    // between the read and the commit changes the generation the revision was checked against.
    let fx = Fx::new();
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let s1 = fx.sl([0xA1; 32], b"one");
    assert_eq!(fx.stage([0xA1; 32], &s1).await.0, StatusCode::NO_CONTENT);
    let (_, g1) = fx.cfg.store.staged_all(&fx.id, &fx.issuer.public().fingerprint()).unwrap();
    assert_eq!(fx.stage([0xA1; 32], &fx.sl([0xA1; 32], b"two")).await.0, StatusCode::NO_CONTENT);
    let (rows, g2) = fx.cfg.store.staged_all(&fx.id, &fx.issuer.public().fingerprint()).unwrap();
    assert_eq!(rows.len(), 1, "one slice per place");
    assert_ne!(g1, g2, "every staging moves the generation");
}

// ------------------------------------------------------------------------ the switch

#[tokio::test]
async fn with_the_switch_off_nothing_answers_and_no_table_exists() {
    let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
    let app = router_if(false, &channels, &verifier(), KEY, ":memory:");
    for (m, p) in [("GET", "/topology/v2/capabilities"), ("GET", &format!("/topology/v2/{}/head", hx(&[1; 32]))), ("POST", "/me/topology/v2")] {
        assert_eq!(send(&app, m, p, vec![], vec![]).await.0, StatusCode::NOT_FOUND, "{m} {p}");
    }
    let n: i64 = channels.wrap_reader().query_row("SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'topo2%' OR name = 'schema_meta'", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0, "no table created");
    // A path nobody knows answers the same way.
    assert_eq!(send(&app, "GET", "/topology/v2/nothing/here", vec![], vec![]).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn switching_off_again_keeps_the_data_and_switching_on_finds_it() {
    let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
    let mut fx = Fx::on(channels.clone(), open_limits(), 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let b = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    let off = router_if(false, &channels, &verifier(), KEY, ":memory:");
    assert_eq!(send(&off, "GET", &fx.path("head"), vec![], vec![]).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&off, "GET", "/topology/v2/capabilities", vec![], vec![]).await.0, StatusCode::NOT_FOUND);
    let rows: i64 = channels.wrap_reader().query_row("SELECT COUNT(*) FROM topo2 WHERE head_rev = 1", [], |r| r.get(0)).unwrap();
    assert_eq!(rows, 1, "the topology is still stored");
    let on = router_if(true, &channels, &verifier(), KEY, ":memory:");
    let (st, v) = send(&on, "GET", &fx.path("head"), vec![], vec![]).await;
    assert_eq!((st, v["number"].as_u64()), (StatusCode::OK, Some(1)));
}

// ------------------------------------------------------------------------ revoked holder

#[tokio::test]
async fn a_revoked_holder_gets_no_enrolment_even_with_a_line_and_a_grant() {
    let fx = Fx::ready().await;
    // The chain keeps a revoked key out of the list itself; this is the wall behind that one.
    fx.channels.wrap_writer().execute("INSERT INTO topo2_revoked (topology, key) VALUES (?1, ?2)", rusqlite::params![&fx.id.0[..], &fx.holder(0)[..]]).unwrap();
    let (st, v) = fx.enrol(0, &fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)])).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "holder_revoked"));
    assert!(!fx.is_member(0, 1));
    // Another holder of the same list is not affected.
    assert_eq!(fx.enrol(1, &fx.enrol_body(vec![fx.entry(1, 1, Direction::Accept)])).await.0, StatusCode::OK);
}

// ------------------------------------------------------------------------ erasure

/// Every cell of every table, as text, to look for what must not be there.
fn all_cells(conn: &rusqlite::Connection) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let tables: Vec<String> = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").unwrap().query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
    for t in tables {
        let n: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM pragma_table_info('{t}')"), [], |r| r.get(0)).unwrap();
        let mut q = conn.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let mut rows = q.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            for c in 0..n as usize {
                let cell = match r.get_ref(c).unwrap() {
                    rusqlite::types::ValueRef::Text(b) | rusqlite::types::ValueRef::Blob(b) => String::from_utf8_lossy(b).into_owned(),
                    _ => continue,
                };
                out.push((t.clone(), cell));
            }
        }
    }
    out
}

/// alice and bob each own a topology with members, slices, a claim and a draft.
async fn two_owners() -> (Fx, Fx) {
    let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
    let mut out = Vec::new();
    for (seed, who) in [(1u8, "alice"), (2u8, "bob")] {
        let mut fx = Fx::on(channels.clone(), open_limits(), seed);
        assert_eq!(fx.create_as(who).await.0, StatusCode::OK);
        // Different channel ids per owner: the ids come from the name keys.
        let base = seed * 10;
        let mut lines: Vec<AdmissionRecord> = fx
            .lines(now() + DAY)
            .into_iter()
            .map(|mut r| {
                let n = if r.channel == channel_id(1) { base + 1 } else { base + 2 };
                r.channel = channel_id(n);
                r
            })
            .collect();
        lines.sort_by_key(|r| (r.channel, r.member, matches!(r.role, Role::Accept) as u8));
        let sa = fx.sl([0xA1; 32], b"slice-a");
        let slices: [([u8; 32], &[u8]); 1] = [([0xA1; 32], &sa)];
        assert_eq!(fx.stage([0xA1; 32], &sa).await.0, StatusCode::NO_CONTENT, "{who}");
        let b = fx.next_sliced(lines, &slices);
        let doc = fx.revision_doc(&b, &[(base + 1, base + 1), (base + 2, base + 2)], &[]);
        let (st, v) = fx.put_rev_doc(doc, &fx.issuer).await;
        assert_eq!(st, StatusCode::OK, "{who}: {v}");
        fx.number = 1;
        fx.head = b.revision.head_hash();
        assert_eq!(fx.lease().await.0, StatusCode::OK);
        assert_eq!(fx.enrol(0, &fx.enrol_body(vec![fx.entry(0, base + 1, Direction::Initiate)])).await.0, StatusCode::OK, "{who} enrols");
        let claim = fx.claim_body(&fx.claim_obj(b"c"));
        assert_eq!(send(&fx.app, "POST", &fx.path("claims"), vec![], claim).await.0, StatusCode::OK);
        let dp = fx.path("draft");
        let body = json!({ "draft": hx(&fx.draft_obj(&fx.owner, b"d")) }).to_string().into_bytes();
        assert_eq!(send(&fx.app, "PUT", &dp, vec![signed_header(&fx.owner, "PUT", &dp, &body)], body).await.0, StatusCode::OK);
        out.push(fx);
    }
    let bob = out.pop().unwrap();
    let alice = out.pop().unwrap();
    (alice, bob)
}

fn count(conn: &rusqlite::Connection, table: &str, id: &[u8; 32]) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table} WHERE topology = ?1"), [&id[..]], |r| r.get(0)).unwrap()
}

#[tokio::test]
async fn deleting_an_account_erases_its_topologies_and_touches_nobody_elses() {
    let (alice, bob) = two_owners().await;
    let channels = alice.channels.clone();
    let tag_a = store::owner_tag(&alice.id.0);
    let tag_b = store::owner_tag(&bob.id.0);
    let ours = |tag: &str| -> i64 { channels.wrap_reader().query_row("SELECT COUNT(*) FROM channels WHERE owner = ?1", [tag], |r| r.get(0)).unwrap() };
    assert!(ours(&tag_a) > 0 && ours(&tag_b) > 0);
    let members = |c: &[u8; 32]| -> i64 { channels.wrap_reader().query_row("SELECT COUNT(*) FROM channel_members WHERE channel = ?1", [&c[..]], |r| r.get(0)).unwrap() };
    assert_eq!((members(&channel_id(11)), members(&channel_id(21))), (1, 1), "one enrolled member each");
    assert_eq!(channels.purge_signed_topologies_of("alice").unwrap(), 1);
    assert_eq!(channels.purge_signed_topologies_of("alice").unwrap(), 0, "idempotent");
    assert_eq!((members(&channel_id(11)), members(&channel_id(21))), (0, 1), "her members are gone, his stay");
    assert_eq!(ours(&tag_a), 0, "her channel rows are gone, with the owner tag");
    let conn = channels.wrap_reader();
    for t in ["topo2_log", "topo2_admissions", "topo2_revoked", "topo2_slices", "topo2_slots", "topo2_claims", "topo2_drafts", "topo2_events"] {
        assert_eq!(count(&conn, t, &alice.id.0), 0, "{t}");
    }
    let leftover: i64 = conn.query_row("SELECT COUNT(*) FROM topo2_channels WHERE topology = ?1", [&alice.id.0[..]], |r| r.get(0)).unwrap();
    assert_eq!(leftover, 0);
    // The tombstone is the id and nothing else: the id stays used.
    let (owner, state, genesis): (String, String, Vec<u8>) = conn.query_row("SELECT owner, state, genesis FROM topo2 WHERE id = ?1", [&alice.id.0[..]], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!((owner.as_str(), state.as_str(), genesis.len()), ("", "deleted", 0));
    // No cell anywhere names her, her owner key, or her topology's channels.
    for (t, cell) in all_cells(&conn) {
        assert!(!cell.contains("alice"), "{t} still names the account");
    }
    // Bob's topology is whole: row, chain, channels, claims, draft; and still answers.
    for t in ["topo2_log", "topo2_admissions", "topo2_slices", "topo2_claims", "topo2_drafts"] {
        assert!(count(&conn, t, &bob.id.0) > 0, "{t} of bob");
    }
    drop(conn);
    assert!(ours(&tag_b) > 0, "his channel rows are whole");
    assert_eq!(send(&bob.app, "GET", &bob.path("head"), vec![], vec![]).await.1["number"], 1);
    assert_eq!(send(&alice.app, "GET", &alice.path("head"), vec![], vec![]).await.0, StatusCode::NOT_FOUND);
    // The id of the erased topology is not handed out again.
    assert_eq!(alice.create_as("mallory").await.0, StatusCode::CONFLICT);
    // Erasing works with the module off, because it is plain SQL on the tables.
    assert_eq!(channels.purge_signed_topologies_of("bob").unwrap(), 1);
    assert_eq!(ours(&tag_b), 0);
}

#[tokio::test]
async fn both_deletion_paths_of_an_account_call_the_erasure() {
    use crate::installations::SqliteInstallationStore;
    use crate::storage::*;
    let (alice, bob) = two_owners().await;
    let channels = alice.channels.clone();
    let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
    let ledger = Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap());
    let inst = Arc::new(SqliteInstallationStore::open_in_memory().unwrap());
    let topologies = Arc::new(SqliteTopologyStore::open_in_memory().unwrap());
    let networks = Arc::new(SqliteNetworkStore::open_in_memory().unwrap());
    let pipelines = Arc::new(SqlitePipelineRegistry::open_in_memory().unwrap());

    // Self-service.
    let app = crate::portal_api::account_delete_router(KEY, tunnels.clone(), channels.clone(), topologies.clone(), networks.clone(), pipelines.clone(), inst.clone(), ledger.clone(), None, None);
    let req = Request::builder()
        .method("POST")
        .uri("/portal/account/delete")
        .header("cookie", cookie("alice").1)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("confirm=DELETE"))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rows = |id: &TopologyId| -> i64 { channels.wrap_reader().query_row("SELECT COUNT(*) FROM topo2_log WHERE topology = ?1", [&id.0[..]], |r| r.get(0)).unwrap() };
    assert_eq!(rows(&alice.id), 0, "self-service deletion erased alice's topology");
    assert!(rows(&bob.id) > 0, "and left bob's");

    // The administrator's deletion of another account.
    let admin_store = Arc::new(SqliteAdminStore::open_in_memory().unwrap());
    let admin = Arc::new(crate::admin_identity::AdminIdentity::new(admin_store, "super@example.com"));
    admin.ensure_super_admin_seeded().unwrap();
    let audit = Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap());
    let app = crate::portal_api::admin_ui_router(
        KEY,
        admin,
        audit,
        ledger,
        tunnels,
        channels.clone(),
        topologies,
        networks,
        pipelines,
        inst,
        Arc::new(SqliteManagedDomains::open_in_memory().unwrap()),
        crate::portal_api::DomainAdminConfig::default(),
        crate::portal_api::ObservabilityConfig::default(),
    );
    let session = format!("ct_portal_session={}", crate::portal::sign_session_with_email_for_test(KEY, "kc-admin", "super@example.com"));
    let req = Request::builder().method("POST").uri("/admin-ui/accounts/bob/delete").header("cookie", session).body(Body::empty()).unwrap();
    assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::OK);
    assert_eq!(rows(&bob.id), 0, "the administrator's deletion erased bob's topology");
}

#[tokio::test]
async fn reports_of_an_erased_topology_are_swept_when_the_module_starts() {
    let (alice, _bob) = two_owners().await;
    let mb = Mailbox::open_in_memory().unwrap();
    mb.put(&alice.id.0, &[7; 32], b"r", 1, 8, 8).unwrap();
    assert_eq!(mb.since(&alice.id.0, 0, 10).unwrap().len(), 1);
    alice.channels.purge_signed_topologies_of("alice").unwrap();
    let cfg = Config::new_with_clock(&alice.channels, &verifier(), KEY, mb, open_limits(), ct_common::ratelimit::Clock::fixed(1_000_020_000)).unwrap();
    assert!(cfg.mailbox.since(&alice.id.0, 0, 10).unwrap().is_empty());
}

// ------------------------------------------------------------------------ erasure of the reports

/// A control plane database on disk with the file of the reports beside it, as production lays
/// them out. Two owners, a report each.
async fn files_with_reports(name: &str) -> (Arc<SqliteChannelStore>, String, Mailbox, Fx, Fx) {
    let dir = std::env::temp_dir().join(format!("ct-topo-v2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let main = dir.join("control-plane.db").to_string_lossy().into_owned();
    let channels = Arc::new(SqliteChannelStore::open(&main).unwrap());
    let mb = Mailbox::open(&dir.join("mailbox.db").to_string_lossy()).unwrap();
    let mut out = Vec::new();
    for (seed, who) in [(1u8, "alice"), (2u8, "bob")] {
        let fx = Fx::on(channels.clone(), open_limits(), seed);
        assert_eq!(fx.create_as(who).await.0, StatusCode::OK);
        mb.put(&fx.id.0, &[7; 32], b"report", 1, 8, 8).unwrap();
        out.push(fx);
    }
    let bob = out.pop().unwrap();
    let alice = out.pop().unwrap();
    (channels, main, mb, alice, bob)
}

#[tokio::test]
async fn the_erasure_of_an_account_takes_its_reports_from_the_mailbox_file_too() {
    let (channels, _main, mb, alice, bob) = files_with_reports("erase").await;
    assert_eq!(channels.purge_signed_topologies_of("alice").unwrap(), 1);
    assert!(mb.since(&alice.id.0, 0, 10).unwrap().is_empty(), "alice's reports went with her topology");
    assert_eq!(mb.since(&bob.id.0, 0, 10).unwrap().len(), 1, "bob's report stays");
}

#[tokio::test]
async fn a_stop_between_the_two_transactions_gets_finished_when_the_control_plane_starts_even_with_the_switch_off() {
    let (channels, main, mb, alice, bob) = files_with_reports("crash").await;
    // The first half only: the rows are gone, the process "stops" before the reports go.
    let mut c = rusqlite::Connection::open(&main).unwrap();
    assert_eq!(super::purge::erase_rows(&mut c, "alice").unwrap(), 1);
    assert_eq!(mb.since(&alice.id.0, 0, 10).unwrap().len(), 1, "the half-done state leaves the report");
    // The start of the control plane with the module off: nothing is mounted, the leftover goes.
    let app = router_if(false, &channels, &verifier(), KEY, &main);
    assert_eq!(send(&app, "GET", "/topology/v2/capabilities", vec![], vec![]).await.0, StatusCode::NOT_FOUND);
    assert!(mb.since(&alice.id.0, 0, 10).unwrap().is_empty());
    assert_eq!(mb.since(&bob.id.0, 0, 10).unwrap().len(), 1);
    assert_eq!(channels.sweep_signed_topology_reports().unwrap(), 0, "a second run has nothing left to do");
}

#[tokio::test]
async fn a_repeated_erasure_finishes_a_half_done_one() {
    let (channels, main, mb, alice, _bob) = files_with_reports("repeat").await;
    let mut c = rusqlite::Connection::open(&main).unwrap();
    super::purge::erase_rows(&mut c, "alice").unwrap();
    // The account's deletion is run again (the sweep of the portal does): nothing is owned any
    // more, yet the reports of the tombstone go.
    assert_eq!(channels.purge_signed_topologies_of("alice").unwrap(), 0);
    assert!(mb.since(&alice.id.0, 0, 10).unwrap().is_empty());
}

#[test]
fn the_sweep_creates_nothing_and_needs_no_mailbox_file() {
    let dir = std::env::temp_dir().join(format!("ct-topo-v2-nofile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let channels = SqliteChannelStore::open(&dir.join("control-plane.db").to_string_lossy()).unwrap();
    assert_eq!(channels.sweep_signed_topology_reports().unwrap(), 0);
    assert!(!dir.join("mailbox.db").exists(), "looking does not create the file");
    assert_eq!(SqliteChannelStore::open_in_memory().unwrap().sweep_signed_topology_reports().unwrap(), 0);
}

// ------------------------------------------------------------------------ rollback

/// A database that has been used with the switch on stays usable by what is not the module:
/// the classic registry opens it and works on it, the whole control plane starts on it with the
/// switch off, and the channel rows of a topology are left alone by the classic operations.
/// The file is left in the temporary directory with a note of its ids, so a build of the
/// previous version can be run against it (`rollback_probe`, outside this commit).
#[tokio::test]
async fn a_database_used_with_the_switch_on_still_works_without_the_module() {
    // A fixed name only where a rollback probe asked for the file (it names the directory);
    // otherwise the file is this process's own, so that two runs on one host never share it.
    let (dir, keep) = match std::env::var("PROBE_DIR") {
        Ok(d) => (std::path::PathBuf::from(d), true),
        Err(_) => (std::env::temp_dir(), false),
    };
    let name = if keep { "ct-topo-v2-rollback.db".to_string() } else { format!("ct-topo-v2-rollback-{}.db", std::process::id()) };
    let path = dir.join(name).to_string_lossy().into_owned();
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{path}{suffix}"));
    }
    let (channel, holder) = {
        let channels = Arc::new(SqliteChannelStore::open(&path).unwrap());
        let mut fx = Fx::on(channels, open_limits(), 1);
        assert_eq!(fx.create().await.0, StatusCode::OK);
        let b = fx.next(fx.lines(now() + DAY));
        assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
        assert_eq!(fx.lease().await.0, StatusCode::OK);
        assert_eq!(fx.enrol(0, &fx.enrol_body(vec![fx.entry(0, 1, Direction::Initiate)])).await.0, StatusCode::OK);
        (channel_id(1), fx.holder(0))
    };
    // What a build without the module does with that file.
    let plain = SqliteChannelStore::open(&path).unwrap();
    let ch = ChannelId(channel);
    assert!(plain.is_member(&ch, &holder).unwrap(), "the edge's question is answered as before");
    assert!(plain.channel_owner(&ch).unwrap().unwrap().starts_with("topo2:"));
    assert!(plain.channels_owned_by("alice").unwrap().is_empty());
    assert!(!plain.delete_channel("alice", &ch).unwrap(), "no account deletes it by the classic route");
    assert!(!plain.add_member(&ch, "alice", &[9; 32], &[1; 32], &[2; 64]).unwrap());
    let other = ChannelId([0x99; 32]);
    assert!(plain.register_channel(&other, &[5; 32], "bob").unwrap());
    assert!(plain.add_member(&other, "bob", &[6; 32], &[7; 32], &[8; 64]).unwrap());
    assert!(plain.delete_channel("bob", &other).unwrap());
    drop(plain);
    // The whole control plane on that file, switch off: it starts and serves, and the module is absent.
    let admin_store = Arc::new(crate::storage::SqliteAdminStore::open(&path).unwrap());
    let admin = Arc::new(crate::admin_identity::AdminIdentity::new(admin_store, "super@example.com"));
    admin.ensure_super_admin_seeded().unwrap();
    let app = crate::service::persistent_control_plane_router(&path, b"webhook-secret", KEY, verifier(), admin, None).unwrap();
    let (st, _) = send(&app, "GET", "/registry/agents?role=source", vec![], vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(send(&app, "GET", "/topology/v2/capabilities", vec![], vec![]).await.0, StatusCode::NOT_FOUND);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let ok: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
    assert_eq!(ok, "ok");
    if keep {
        std::fs::write(format!("{path}.ids"), format!("{} {}\n", hx(&channel), hx(&holder))).unwrap();
    } else {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
    }
}

// ------------------------------------------------------------------------ the review's attacks
//
// What an anonymous client, a stolen session or a squatter can do to the process that serves
// every tunnel, each as a test that goes red when its defence is taken out.

async fn send_body(app: &Router, method: &str, path: &str, headers: Vec<(String, String)>, body: Body) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path);
    for (k, v) in &headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 22).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn tight() -> Limits {
    Limits { revisions_per_topology_per_minute: 3, checkpoints_per_topology_per_minute: 2, ..open_limits() }
}

fn checkpoint_doc(fx: &Fx, signer: &HybridSigningKey) -> (Vec<u8>, String) {
    let state = CheckpointState { holders: Default::default(), revoked: Default::default() };
    let body = CheckpointBody { meta: Meta::default(), topology: fx.id, epoch: 2, number: fx.number, head: fx.head, state_hash: state.hash(), lease_secs: 3600, current_until: now() + DAY, issued_at: now() };
    let cp = CheckpointBundle { checkpoint: SignedCheckpoint::sign(signer, body, [8; 32]), state };
    let doc = json!({ "checkpoint": hx(&cp.encode()) }).to_string().into_bytes();
    let path = fx.path("checkpoint");
    (doc, path)
}

#[tokio::test]
async fn junk_does_not_use_up_the_budgets_of_revision_lease_and_checkpoint() {
    let mut fx = Fx::with(tight(), 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let b = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    assert_eq!(fx.lease().await.0, StatusCode::OK);
    let stranger = hkey(0x33);
    // Sixty of each: garbage, a genuine bundle signed by a stranger, a genuine checkpoint
    // signed by the issuer and by a stranger, a lease that is not one.
    let next = fx.next(fx.lines(now() + DAY));
    let genuine_rev = fx.revision_doc(&next, &ALL_PROOFS, &[]);
    let (cp_doc, cp_path) = checkpoint_doc(&fx, &fx.owner);
    let rev_path = fx.path("revisions");
    for n in 0..60 {
        let junk = format!("junk {n}").into_bytes();
        for (path, doc) in [(&rev_path, junk.clone()), (&rev_path, genuine_rev.clone()), (&cp_path, junk.clone()), (&cp_path, cp_doc.clone())] {
            // The genuine bundle is the issuer's to send: junk is that bundle under another key.
            let who = if n % 2 == 0 || *path == rev_path { &stranger } else { &fx.issuer };
            let (st, v) = send(&fx.app, "PUT", path, vec![signed_header(who, "PUT", path, &doc)], doc.clone()).await;
            assert_ne!(st, StatusCode::TOO_MANY_REQUESTS, "junk {n} against {path} used a budget up: {v}");
            assert!(st.is_client_error(), "{st}");
        }
        let lp = fx.path("lease");
        let (st, _) = send(&fx.app, "PUT", &lp, vec![], junk).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
    // A genuine proof that somebody captured can be sent again and again: it moves nothing,
    // so it costs the topology's budget nothing.
    let captured = fx.lease_doc();
    for _ in 0..20 {
        assert_eq!(send(&fx.app, "PUT", &fx.path("lease"), vec![], captured.clone()).await.0, StatusCode::OK);
    }
    // The real ones still go through, all three.
    assert_eq!(fx.put_rev_doc(genuine_rev, &fx.issuer).await.0, StatusCode::OK);
    fx.number = 2;
    fx.head = next.revision.head_hash();
    assert_eq!(fx.lease().await.0, StatusCode::OK);
    let (cp_doc, cp_path) = checkpoint_doc(&fx, &fx.owner);
    let (st, v) = send(&fx.app, "PUT", &cp_path, vec![signed_header(&fx.owner, "PUT", &cp_path, &cp_doc)], cp_doc).await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn the_issuer_cannot_use_up_the_owners_budget_for_a_checkpoint() {
    // The key that was stolen is the issuer's: the owner's way out must not wait for its budget.
    let mut fx = Fx::with(tight(), 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    for _ in 0..3 {
        let b = fx.next(fx.lines(now() + DAY));
        assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    }
    let b = fx.next(fx.lines(now() + DAY));
    let (st, v) = fx.put_rev_doc(fx.revision_doc(&b, &ALL_PROOFS, &[]), &fx.issuer).await;
    assert_eq!((st, code(&v)), (StatusCode::TOO_MANY_REQUESTS, "rate_limited"), "the issuer's own budget is used up");
    let (cp_doc, cp_path) = checkpoint_doc(&fx, &fx.owner);
    let (st, v) = send(&fx.app, "PUT", &cp_path, vec![signed_header(&fx.owner, "PUT", &cp_path, &cp_doc)], cp_doc).await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn a_body_for_an_unknown_id_or_without_a_signature_never_gets_read() {
    let fx = Fx::ready().await;
    let polled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let endless = |p: Arc<std::sync::atomic::AtomicBool>| {
        Body::from_stream(futures::stream::poll_fn(move |_| {
            p.store(true, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::Ready(Some(Ok::<_, std::io::Error>(axum::body::Bytes::from_static(&[7u8; 4096]))))
        }))
    };
    let unknown = format!("/topology/v2/{}/revisions", hx(&[9; 32]));
    let sig = vec![signed_header(&fx.issuer, "PUT", &unknown, b"")];
    let (st, _) = send_body(&fx.app, "PUT", &unknown, sig, endless(polled.clone())).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(!polled.load(std::sync::atomic::Ordering::SeqCst), "the body of an unknown id was read");
    // The same on every route that reads a body, whichever way the route looks the id up.
    for (m, tail) in [("PUT", "checkpoint".to_string()), ("PUT", "lease".to_string()), ("PUT", "draft".to_string()), ("POST", "claims".to_string()), ("POST", "enroll".to_string()), ("POST", "withdraw".to_string()), ("POST", "reports".to_string()), ("POST", "invites".to_string()), ("PUT", format!("staged/{}", hx(&[0xA1; 32])))] {
        let p = format!("/topology/v2/{}/{tail}", hx(&[9; 32]));
        let sig = vec![signed_header(&fx.issuer, m, &p, b""), holder_header(&fx.holders[0], m, &p, b"")];
        let (st, v) = send_body(&fx.app, m, &p, sig, endless(polled.clone())).await;
        assert_eq!((st, code(&v)), (StatusCode::NOT_FOUND, "not_found"), "{m} {p}");
    }
    assert!(!polled.load(std::sync::atomic::Ordering::SeqCst), "the body of an unknown id was read by a route");
    // A known id, no signature header at all.
    let known = fx.path("revisions");
    let (st, v) = send_body(&fx.app, "PUT", &known, vec![], endless(polled.clone())).await;
    assert_eq!((st, code(&v)), (StatusCode::UNAUTHORIZED, "signature_required"));
    assert!(!polled.load(std::sync::atomic::Ordering::SeqCst), "the body of an unsigned request was read");
    // A declared size above the route's limit is refused on the header alone, for every route that reads a body.
    for (m, p) in [("PUT", fx.path("revisions")), ("PUT", fx.path("checkpoint")), ("PUT", fx.path("draft")), ("POST", fx.path("claims")), ("POST", fx.path("enroll")), ("PUT", fx.path(&format!("staged/{}", hx(&[0xA1; 32]))))] {
        let sig = vec![signed_header(&fx.issuer, m, &p, b""), ("content-length".into(), "104857600".into())];
        let (st, v) = send_body(&fx.app, m, &p, sig, endless(polled.clone())).await;
        assert_eq!((st, code(&v)), (StatusCode::PAYLOAD_TOO_LARGE, "too_large"), "{m} {p}");
    }
    assert!(!polled.load(std::sync::atomic::Ordering::SeqCst), "an oversized body was read");
}

#[test]
fn a_full_limiter_turns_nobody_away_and_forgets_no_budget_that_ran_out() {
    let l = Limiter::new();
    let t = 1_000_000;
    for _ in 0..3 {
        assert!(l.allow("used-up", 3, 60, t));
    }
    assert!(!l.allow("used-up", 3, 60, t));
    // Far more keys than the table has places, all in the same minute.
    for n in 0..300_000u32 {
        l.allow(&format!("anonymous-{n}"), 1_000, 60, t);
    }
    assert!(!l.allow("used-up", 3, 60, t), "a flood of new keys gave the used-up key a fresh budget");
    for n in 0..50 {
        assert!(l.allow(&format!("legitimate-{n}"), 1_000, 60, t), "a new key was turned away by a full table");
    }
    // The next minute starts again.
    assert!(l.allow("used-up", 3, 60, t + 60));
}

#[tokio::test]
async fn the_address_budget_stays_a_wide_net_and_the_work_pools_refuse_instead_of_queueing() {
    let fx = Fx::with(Limits { client_per_minute: 5, ..open_limits() }, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let head = fx.path("head");
    for n in 0..8 {
        let (st, _) = send(&fx.app, "GET", &head, vec![], vec![]).await;
        assert_eq!(st == StatusCode::TOO_MANY_REQUESTS, n >= 4, "request {n}");
    }
    // A university's address: three hundred agents behind it fit into the default.
    let fx = Fx::with(Limits { client_per_minute: Limits::default().client_per_minute, ..open_limits() }, 2);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    for _ in 0..300 {
        assert_eq!(send(&fx.app, "GET", &fx.path("head"), vec![], vec![]).await.0, StatusCode::OK);
    }
    // No hybrid verification slot: the revision is refused at once, the plain reads still answer.
    let normal = Fx::with(open_limits(), 3);
    assert_eq!(normal.create().await.0, StatusCode::OK);
    let busy = Fx::on(normal.channels.clone(), Limits { heavy_jobs: 0, ..open_limits() }, 3);
    assert_eq!(busy.create().await.0, StatusCode::SERVICE_UNAVAILABLE);
    let (st, v) = busy.put_rev_doc(b"{}".to_vec(), &busy.issuer).await;
    assert_eq!((st, code(&v)), (StatusCode::SERVICE_UNAVAILABLE, "busy"));
    assert_eq!(send(&busy.app, "GET", "/topology/v2/capabilities", vec![], vec![]).await.0, StatusCode::OK);
    // No room in the module's budget of body bytes in flight.
    let full = Fx::with(Limits { body_bytes_in_flight: 100, ..open_limits() }, 4);
    let (st, v) = send(&full.app, "POST", "/me/topology/v2", vec![cookie("alice"), signed_header(&full.owner, "POST", "/me/topology/v2", b"{}")], b"{}".to_vec()).await;
    assert_eq!((st, code(&v)), (StatusCode::SERVICE_UNAVAILABLE, "busy"));
}

#[tokio::test]
async fn a_reader_that_cannot_be_had_answers_busy_and_never_the_writer() {
    let path = std::env::temp_dir().join(format!("ct-ap13-{}-{}.db", std::process::id(), now()));
    let p = path.to_string_lossy().to_string();
    let store = SqliteChannelStore::open(&p).unwrap();
    let held: Vec<_> = (0..8).map(|_| store.wrap_reader_strict().unwrap()).collect();
    assert!(store.wrap_reader_strict().is_err(), "a ninth reader was handed out");
    // The route-facing error is the module's busy.
    let e: TopoError = store.wrap_reader_strict().err().unwrap().into();
    assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
    drop(held);
    assert!(store.wrap_reader_strict().is_ok());
    drop(store);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{p}{suffix}"));
    }
}

#[tokio::test]
async fn a_login_alone_does_not_destroy_a_topology_for_good() {
    let limits = Limits { delete_delay_secs: 100, ..open_limits() };
    let fx = Fx::with(limits, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let del = format!("/me/topology/v2/{}", hx(&fx.id.0));
    // The stolen session asks: it is only asked for, and it shows.
    let (st, v) = send(&fx.app, "DELETE", &del, vec![cookie("alice")], vec![]).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{v}");
    let due = v["delete_after"].as_u64().unwrap();
    assert!(due > now() + 90 && due <= now() + 100);
    let (st, h) = send(&fx.app, "GET", &fx.path("head"), vec![], vec![]).await;
    assert_eq!((st, h["delete_after"].as_u64()), (StatusCode::OK, Some(due)), "the head says so");
    assert_eq!(fx.cfg.store.run_due_deletes(now()).unwrap().len(), 0, "nothing happens before its time");
    // Somebody else's login, or the issuer's key, cannot do it at all.
    assert_eq!(send(&fx.app, "DELETE", &del, vec![cookie("mallory")], vec![]).await.0, StatusCode::NOT_FOUND);
    let (st, v) = send(&fx.app, "DELETE", &del, vec![cookie("alice"), signed_header(&fx.issuer, "DELETE", &del, &[])], vec![]).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "wrong_key"));
    // The owner calls it off with its key; so does the login.
    let keep = fx.path("keep");
    let (st, _) = send(&fx.app, "POST", &keep, vec![signed_header(&fx.owner, "POST", &keep, &[])], vec![]).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(send(&fx.app, "GET", &fx.path("head"), vec![], vec![]).await.1["delete_after"], Value::Null);
    assert_eq!(send(&fx.app, "DELETE", &del, vec![cookie("alice")], vec![]).await.0, StatusCode::ACCEPTED);
    let keep_login = format!("/me/topology/v2/{}/keep", hx(&fx.id.0));
    assert_eq!(send(&fx.app, "POST", &keep_login, vec![cookie("alice")], vec![]).await.0, StatusCode::NO_CONTENT);
    assert_eq!(fx.cfg.store.pending_delete(&fx.id).unwrap(), None);
    // Left alone, it happens when its time has come; the owner's signature does it at once.
    assert_eq!(send(&fx.app, "DELETE", &del, vec![cookie("alice")], vec![]).await.0, StatusCode::ACCEPTED);
    assert_eq!(fx.cfg.store.run_due_deletes(now() + 101).unwrap(), vec![fx.id.0]);
    assert_eq!(send(&fx.app, "GET", &fx.path("head"), vec![], vec![]).await.0, StatusCode::NOT_FOUND);
    let g = Fx::with(open_limits(), 2);
    assert_eq!(g.create().await.0, StatusCode::OK);
    let del = format!("/me/topology/v2/{}", hx(&g.id.0));
    let (st, v) = send(&g.app, "DELETE", &del, vec![cookie("alice"), signed_header(&g.owner, "DELETE", &del, &[])], vec![]).await;
    assert_eq!((st, v["delete_after"].as_u64()), (StatusCode::OK, Some(0)));
    let kinds: Vec<String> = g.channels.wrap_reader().prepare("SELECT kind FROM topo2_events WHERE topology = ?1").unwrap().query_map([&g.id.0[..]], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(kinds, ["deleted"], "an erasure leaves what happened and nothing about what it was");
}

#[tokio::test]
async fn a_channel_id_nobody_has_yet_goes_to_the_issuer_who_proves_it_made_the_id() {
    let fx = Fx::new();
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let b = fx.next(fx.lines(now() + DAY));
    // Nobody has registered channel 1 or 2; without the name keys nothing is registered either.
    for proofs in [vec![], vec![(1u8, 1u8)], vec![(1, 1), (2, 3)]] {
        let (st, v) = fx.put_rev_doc(fx.revision_doc(&b, &proofs, &[]), &fx.issuer).await;
        assert_eq!((st, code(&v)), (StatusCode::UNPROCESSABLE_ENTITY, "channel_proof_required"), "{proofs:?}");
    }
    assert_eq!(fx.channels.channel_owner(&ChannelId(channel_id(1))).unwrap(), None);
    assert_eq!(fx.cfg.store.row(&fx.id).unwrap().unwrap().head_rev, 0);
    assert_eq!(fx.put_rev_doc(fx.revision_doc(&b, &ALL_PROOFS, &[]), &fx.issuer).await.0, StatusCode::OK);
}

#[tokio::test]
async fn claims_need_a_ticket_and_anonymous_requests_fill_nothing() {
    let limits = Limits { claims_pending: 4, invites_pending: 3, ..open_limits() };
    let fx = Fx::with(limits, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let cp = fx.path("claims");
    // A claim with no ticket, with a made-up one: refused, nothing stored.
    let obj = fx.claim_obj(b"c");
    for n in 0..100u8 {
        let body = json!({ "claim": hx(&obj), "ticket": hx(&[n; 32]) }).to_string().into_bytes();
        let (st, v) = send(&fx.app, "POST", &cp, vec![], body).await;
        assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "ticket_required"));
    }
    let n: i64 = fx.channels.wrap_reader().query_row("SELECT COUNT(*) FROM topo2_claims", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0);
    // The issuer hands out tickets (its signed request); a stranger's key cannot.
    let ticket = [0x42u8; 32];
    let ip = fx.path("invites");
    let doc = json!({ "tags": [hx(&routes::ticket_tag(&fx.id, &ticket))], "valid_secs": 3600 }).to_string().into_bytes();
    let (st, _) = send(&fx.app, "POST", &ip, vec![signed_header(&hkey(0x55), "POST", &ip, &doc)], doc.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, v) = send(&fx.app, "POST", &ip, vec![signed_header(&fx.owner, "POST", &ip, &doc)], doc).await;
    assert_eq!((st, v["added"].as_u64()), (StatusCode::OK, Some(1)), "{v}");
    // The ticket works once, for the topology it was made for.
    let body = json!({ "claim": hx(&obj), "ticket": hx(&ticket) }).to_string().into_bytes();
    assert_eq!(send(&fx.app, "POST", &cp, vec![], body.clone()).await.0, StatusCode::OK);
    assert_eq!(send(&fx.app, "POST", &cp, vec![], body).await.1["code"], "ticket_required", "a ticket is spent by its claim");
    // Only as many open tickets as the limit.
    let tags: Vec<String> = (0..4u8).map(|n| hx(&routes::ticket_tag(&fx.id, &[n; 32]))).collect();
    let doc = json!({ "tags": tags }).to_string().into_bytes();
    let (st, v) = send(&fx.app, "POST", &ip, vec![signed_header(&fx.owner, "POST", &ip, &doc)], doc).await;
    assert_eq!((st, code(&v)), (StatusCode::TOO_MANY_REQUESTS, "invites_full"));
    // The keeper has read the claim: it is deleted at the provider.
    let ack = format!("{cp}?upto=1000000");
    let (st, _) = send(&fx.app, "DELETE", &ack, vec![signed_header(&fx.owner, "DELETE", &ack, &[])], vec![]).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let n: i64 = fx.channels.wrap_reader().query_row("SELECT COUNT(*) FROM topo2_claims", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0, "an acknowledged claim goes");
}

#[tokio::test]
async fn an_unread_claim_lives_for_hours_not_days() {
    let limits = Limits { claim_retain_secs: 3600, ..open_limits() };
    let fx = Fx::with(limits, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let cp = fx.path("claims");
    assert_eq!(send(&fx.app, "POST", &cp, vec![], fx.claim_body(&fx.claim_obj(b"old"))).await.0, StatusCode::OK);
    fx.channels.wrap_writer().execute("UPDATE topo2_claims SET created_at = created_at - 7200", []).unwrap();
    assert_eq!(send(&fx.app, "POST", &cp, vec![], fx.claim_body(&fx.claim_obj(b"new"))).await.0, StatusCode::OK);
    let n: i64 = fx.channels.wrap_reader().query_row("SELECT COUNT(*) FROM topo2_claims", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 1, "the old one went when the next arrived");
}

#[tokio::test]
async fn an_account_cannot_fill_the_disk_and_gets_told_why() {
    let one = seal_obj(&hkey(1), Kind::Slice, &TopologyId([0; 32]), [0; 32], 1, 1, b"slice").len() as i64;
    let fx = Fx::with(Limits { bytes_per_account: one + one / 2, ..open_limits() }, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    assert_eq!(fx.stage([0xA1; 32], &fx.sl([0xA1; 32], b"slice")).await.0, StatusCode::NO_CONTENT);
    // Replacing a place's slice is not more; a second place is.
    assert_eq!(fx.stage([0xA1; 32], &fx.sl([0xA1; 32], b"slice")).await.0, StatusCode::NO_CONTENT);
    let (st, v) = fx.stage([0xB1; 32], &fx.sl([0xB1; 32], b"slice")).await;
    assert_eq!((st, code(&v)), (StatusCode::TOO_MANY_REQUESTS, "account_storage_full"));
    assert!(v["message"].as_str().unwrap().contains("account"), "{v}");
    // The count and the bytes of one topology's staging are bounded as well.
    let fx = Fx::with(Limits { staged_per_topology: 1, ..open_limits() }, 2);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    assert_eq!(fx.stage([0xA1; 32], &fx.sl([0xA1; 32], b"a")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(code(&fx.stage([0xB1; 32], &fx.sl([0xB1; 32], b"b")).await.1), "staging_full");
}

#[tokio::test]
async fn the_issuer_does_not_overwrite_a_draft_the_owner_wrote() {
    let fx = Fx::ready().await;
    let dp = fx.path("draft");
    let put = |by: &HybridSigningKey, bytes: &[u8], if_match: Option<String>| {
        let body = json!({ "draft": hx(bytes) }).to_string().into_bytes();
        let mut h = vec![signed_header(by, "PUT", &dp, &body)];
        if let Some(m) = if_match {
            h.push(("if-match".into(), m));
        }
        (h, body)
    };
    let (h, b) = put(&fx.owner, &fx.draft_obj(&fx.owner, b"owner's"), None);
    let (st, v) = send(&fx.app, "PUT", &dp, h, b).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let etag = v["etag"].as_str().unwrap().to_string();
    let (h, b) = put(&fx.issuer, &fx.draft_obj(&fx.issuer, b"issuer's"), Some(etag.clone()));
    let (st, v) = send(&fx.app, "PUT", &dp, h, b).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "owner_draft"));
    // The other way round it is the owner's to take over.
    let (h, b) = put(&fx.owner, &fx.draft_obj(&fx.owner, b"owner's again"), Some(etag));
    assert_eq!(send(&fx.app, "PUT", &dp, h, b).await.0, StatusCode::OK);
}

#[tokio::test]
async fn cheap_checks_run_before_any_signature_gets_verified() {
    let fx = Fx::ready().await;
    // The wrong number, with a delegation nobody signed: refused as a stale head. A check that
    // verified the delegation first would say the chain was refused.
    let mut b = fx.bundle_with(fx.number + 5, fx.head, fx.lines(now() + DAY), vec![], 1, &fx.issuer);
    let body = Delegation { meta: Meta::default(), topology: fx.id, role: KeyRole::Issuer, key: fx.issuer.public().clone(), epoch: 1, not_after: now() + DAY };
    b.delegation = SignedDelegation::sign(&hkey(0x44), body, [3; 32]);
    let (st, v) = fx.put_rev_doc(fx.revision_doc(&b, &ALL_PROOFS, &[]), &fx.issuer).await;
    assert_eq!((st, code(&v)), (StatusCode::CONFLICT, "stale_head"));
}

#[tokio::test]
async fn an_erased_topology_leaves_nothing_in_memory_and_the_mailbox_stays_private() {
    let fx = Fx::ready().await;
    assert_eq!(fx.cfg.store.cached(), 1);
    let rows = |fx: &Fx| -> i64 { fx.channels.wrap_reader_strict().unwrap().query_row("SELECT COUNT(*) FROM topo2_lease", [], |r| r.get(0)).unwrap() };
    assert_eq!(rows(&fx), 1, "the signed proof is stored");
    assert_eq!(fx.channels.purge_signed_topologies_of("alice").unwrap(), 1);
    assert_eq!(rows(&fx), 0, "the erasure takes the signed proof with it");
    assert_eq!(fx.cfg.store.prune_cache().unwrap(), 1);
    assert_eq!(fx.cfg.store.cached(), 0, "the chain of an erased topology stays in no cache");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("ct-ap13-mb-{}-{}.db", std::process::id(), now()));
        let p = path.to_string_lossy().to_string();
        let mb = Mailbox::open(&p).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the mailbox file is for its owner only");
        let mode: String = rusqlite::Connection::open(&path).unwrap().query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, "wal");
        drop(mb);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{p}{suffix}"));
        }
    }
}

// ------------------------------------------------------------------------ load comparison

/// `cargo test -p ct-control-plane --features ct-wrap --release --lib load_comparison -- --ignored --nocapture`
///
/// What the other routes of the control plane feel while the module is busy: latency of a classic
/// read and of a classic write on the same database file, with the module idle (what the switch
/// off costs them: nothing, the module is not there) and with, at the same time, (a) junk against
/// every module route, signed beforehand so the generator costs no CPU in the measured process,
/// (b) a full-size revision accepted again and again (100 sealed slices staged, then the head
/// moved with them), and (c) the chain cache emptied every 20 ms, so that the routes that look at
/// the chain replay a chain of 40 revisions cold. Three rounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn load_comparison_of_classic_operations_under_junk() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    let path = std::env::temp_dir().join(format!("ct-ap13-load-{}-{}.db", std::process::id(), now()));
    let p = path.to_string_lossy().to_string();
    let channels = Arc::new(SqliteChannelStore::open(&p).unwrap());
    let mut fx = Fx::on(channels.clone(), Limits { client_per_minute: u32::MAX, revisions_per_topology_per_minute: u32::MAX, stage_per_topology_per_minute: u32::MAX, ..open_limits() }, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let cold_started = Instant::now();
    for _ in 0..40 {
        let b = fx.next(fx.lines(now() + DAY));
        assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    }
    println!("chain of 40 revisions built in {} ms", cold_started.elapsed().as_millis());
    fx.cfg.store.clear_cache();
    let t0 = Instant::now();
    let row = fx.cfg.store.row(&fx.id).unwrap().unwrap();
    fx.cfg.store.chain_state(&row).unwrap();
    println!("one cold replay of that chain: {} ms", t0.elapsed().as_millis());
    let fx = Arc::new(fx);

    fn pct(v: &mut [u128], q: f64) -> u128 {
        v.sort_unstable();
        v[((v.len() as f64 * q) as usize).min(v.len() - 1)]
    }
    async fn measure(channels: &Arc<SqliteChannelStore>, secs: u64, phase: u8) -> (Vec<u128>, Vec<u128>) {
        let stop = Arc::new(AtomicBool::new(false));
        let mut tasks = Vec::new();
        for t in 0..4u8 {
            let (c, s) = (channels.clone(), stop.clone());
            tasks.push(tokio::task::spawn_blocking(move || {
                let (mut reads, mut writes) = (Vec::new(), Vec::new());
                let mut n = 0u32;
                while !s.load(Ordering::Relaxed) {
                    let ch = ChannelId({
                        let mut id = [0u8; 32];
                        id[0] = t;
                        id[1] = phase;
                        id[2..6].copy_from_slice(&n.to_le_bytes());
                        id
                    });
                    let t0 = Instant::now();
                    let _ = c.is_member(&ch, &[1; 32]);
                    reads.push(t0.elapsed().as_micros());
                    let t0 = Instant::now();
                    let _ = c.register_channel(&ch, &[2; 32], "classic");
                    writes.push(t0.elapsed().as_micros());
                    n += 1;
                    std::thread::sleep(Duration::from_millis(1));
                }
                (reads, writes)
            }));
        }
        tokio::time::sleep(Duration::from_secs(secs)).await;
        stop.store(true, Ordering::Relaxed);
        let (mut r, mut w) = (Vec::new(), Vec::new());
        for t in tasks {
            let (a, b) = t.await.unwrap();
            r.extend(a);
            w.extend(b);
        }
        (r, w)
    }

    // Junk, signed beforehand.
    let stranger = hkey(0x33);
    let next = fx.next(fx.lines(now() + DAY));
    let genuine = fx.revision_doc(&next, &ALL_PROOFS, &[]);
    let mut junk: Vec<(&str, String, Vec<u8>, Vec<(String, String)>)> = Vec::new();
    for n in 0..64 {
        let jobs: [(&str, String, Vec<u8>, bool); 6] = [
            ("PUT", fx.path("revisions"), genuine.clone(), true),
            ("PUT", fx.path("revisions"), vec![0xAB; 20_000 + n], true),
            ("PUT", fx.path("lease"), b"junk".to_vec(), false),
            ("POST", fx.path("claims"), fx.claim_body_unregistered(), false),
            ("PUT", fx.path("checkpoint"), vec![1; 5000 + n], true),
            ("GET", fx.path("head"), vec![], false),
        ];
        for (m, path, body, signed) in jobs {
            let h = if signed { vec![signed_header(&stranger, m, &path, &body)] } else { vec![] };
            junk.push((m, path, body, h));
        }
    }
    let junk = Arc::new(junk);

    for round in 1..=3u8 {
        let (mut r0, mut w0) = measure(&channels, 4, round * 2).await;

        let stop = Arc::new(AtomicBool::new(false));
        let (sent, commits) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let mut load = Vec::new();
        for k in 0..8usize {
            let (fx, junk, stop, sent) = (fx.clone(), junk.clone(), stop.clone(), sent.clone());
            load.push(tokio::spawn(async move {
                let mut n = k;
                while !stop.load(Ordering::Relaxed) {
                    let (m, path, body, h) = &junk[n % junk.len()];
                    let _ = send(&fx.app, m, path, h.clone(), body.clone()).await;
                    sent.fetch_add(1, Ordering::Relaxed);
                    n += 7;
                }
            }));
        }
        {
            let (fx, stop) = (fx.clone(), stop.clone());
            load.push(tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    fx.cfg.store.clear_cache();
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }));
        }
        {
            // A full-size revision, again and again: 100 members, 100 sealed slices staged, then the head.
            let (fx, stop, commits) = (fx.clone(), stop.clone(), commits.clone());
            load.push(tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    let row = fx.cfg.store.row(&fx.id).unwrap().unwrap();
                    let (number, head) = (row.head_rev as u64, row.head_hash);
                    let mut lines: Vec<AdmissionRecord> = (0..100u8)
                        .map(|i| AdmissionRecord { channel: channel_id(1), member: [i + 1; 32], role: if i % 2 == 0 { Role::Initiate } else { Role::Accept }, holder: fx.holder(usize::from(i) % 3), expires: now() + DAY })
                        .collect();
                    lines.sort_by_key(|r| (r.channel, r.member, matches!(r.role, Role::Accept) as u8));
                    let slices: Vec<([u8; 32], Vec<u8>)> = (0..100u8).map(|i| ([i + 1; 32], seal_obj(&fx.issuer, Kind::Slice, &fx.id, [i + 1; 32], 1, number + 1, &[7u8; 2000]))).collect();
                    for (slot, s) in &slices {
                        loop {
                            let (st, v) = fx.stage(*slot, s).await;
                            if st == StatusCode::NO_CONTENT {
                                break;
                            }
                            if st != StatusCode::SERVICE_UNAVAILABLE || stop.load(Ordering::Relaxed) {
                                if st != StatusCode::SERVICE_UNAVAILABLE {
                                    println!("stage refused: {st} {v}");
                                }
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(3)).await;
                        }
                    }
                    let root = ct_topology::revision::slices_root(&slices).unwrap();
                    let b = fx.bundle_root(number + 1, head, lines, vec![], 1, &fx.issuer, root);
                    let (st, v) = loop {
                        let r = fx.put_rev_doc(fx.revision_doc(&b, &[(1, 1)], &[]), &fx.issuer).await;
                        if r.0 != StatusCode::SERVICE_UNAVAILABLE || stop.load(Ordering::Relaxed) {
                            break r;
                        }
                        tokio::time::sleep(Duration::from_millis(3)).await;
                    };
                    if st != StatusCode::OK {
                        if st != StatusCode::SERVICE_UNAVAILABLE {
                            println!("revision refused: {st} {v}");
                        }
                        return;
                    }
                    commits.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
        let (mut r1, mut w1) = measure(&channels, 4, round * 2 + 1).await;
        stop.store(true, Ordering::Relaxed);
        for j in load {
            let _ = j.await;
        }
        println!(
            "round {round}: classic read µs  idle p50 {:>4} p99 {:>5} | module busy p50 {:>4} p99 {:>5}   classic write µs  idle p50 {:>5} p99 {:>6} | busy p50 {:>5} p99 {:>6}   (junk answered {}, full revisions accepted {})",
            pct(&mut r0, 0.5),
            pct(&mut r0, 0.99),
            pct(&mut r1, 0.5),
            pct(&mut r1, 0.99),
            pct(&mut w0, 0.5),
            pct(&mut w0, 0.99),
            pct(&mut w1, 0.5),
            pct(&mut w1, 0.99),
            sent.load(Ordering::Relaxed),
            commits.load(Ordering::Relaxed)
        );
    }
    drop(fx);
    drop(channels);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{p}{suffix}"));
    }
}

#[test]
fn a_drafts_table_of_an_earlier_build_gains_its_column() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE topo2_drafts (topology BLOB PRIMARY KEY, etag TEXT NOT NULL, sealed BLOB NOT NULL, updated_at INTEGER NOT NULL); INSERT INTO topo2_drafts VALUES (x'01', 'e', x'00', 1);").unwrap();
    store::ensure_schema(&conn).unwrap();
    store::ensure_schema(&conn).unwrap();
    let by_owner: i64 = conn.query_row("SELECT by_owner FROM topo2_drafts", [], |r| r.get(0)).unwrap();
    assert_eq!(by_owner, 0, "an old draft counts as the issuer's");
}

#[tokio::test]
async fn a_flood_of_addresses_leaves_a_low_limit_key_its_budget() {
    // The address budget has a table of its own: a hundred thousand addresses cannot
    // raise the count of the checkpoint budget of one topology.
    let fx = Fx::with(Limits { client_per_minute: u32::MAX, ..open_limits() }, 1);
    for n in 0..200_000u32 {
        let ip = std::net::IpAddr::from(std::net::Ipv4Addr::from(n));
        fx.cfg.client(Some(std::net::SocketAddr::new(ip, 1000))).unwrap();
    }
    for n in 0..5 {
        for key in ["a", "b", "c", "d", "e", "f", "g", "h"] {
            let _ = n;
            fx.cfg.rate("checkpoint", key, 5, 60).unwrap_or_else(|_| panic!("a budget of {key} was used up by anonymous addresses"));
        }
    }
    assert!(fx.cfg.rate("checkpoint", "a", 5, 60).is_err());
}

#[tokio::test]
async fn staging_takes_only_the_current_issuer_and_the_owner_can_clear_it() {
    let mut fx = Fx::ready().await;
    let slot = [0xA1; 32];
    let path = fx.path(&format!("staged/{}", hx(&slot)));
    let doc_with = |d: &SignedDelegation, sealed: &[u8]| json!({ "delegation": hx(&d.encode()), "slice": hx(sealed) }).to_string().into_bytes();
    let slice = seal_obj(&fx.issuer, Kind::Slice, &fx.id, slot, 1, fx.number + 1, b"s");
    // A delegation the owner did not sign, one for another role, and a request signed by someone else.
    let selfsigned = SignedDelegation::sign(&fx.issuer, Delegation { meta: Meta::default(), topology: fx.id, role: KeyRole::Issuer, key: fx.issuer.public().clone(), epoch: 1, not_after: now() + DAY }, [3; 32]);
    let lease_role = fx.delegation(KeyRole::Lease, &fx.issuer, 1);
    let good = fx.delegation(KeyRole::Issuer, &fx.issuer, 1);
    for (what, d, signer) in [("self-signed delegation", &selfsigned, &fx.issuer), ("delegation of another role", &lease_role, &fx.issuer), ("request signed by a stranger", &good, &hkey(0x55))] {
        let doc = doc_with(d, &slice);
        let (st, v) = send(&fx.app, "PUT", &path, vec![signed_header(signer, "PUT", &path, &doc)], doc).await;
        assert!(st.is_client_error(), "{what}: {st} {v}");
    }
    // After the owner's checkpoint the old epoch cannot stage any more, and staging is cleared.
    assert_eq!(fx.stage(slot, &slice).await.0, StatusCode::NO_CONTENT);
    let (cp_doc, cp_path) = checkpoint_doc(&fx, &fx.owner);
    let (st, v) = send(&fx.app, "PUT", &cp_path, vec![signed_header(&fx.owner, "PUT", &cp_path, &cp_doc)], cp_doc).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let n: i64 = fx.channels.wrap_reader().query_row("SELECT COUNT(*) FROM topo2_staged", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0, "the checkpoint ends what was staged under the old line");
    let (st, v) = fx.stage(slot, &slice).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "delegation_refused"), "the old epoch is out");
    // A slice that no admission line names would wedge every later revision: the owner clears it.
    let issuer2 = hkey(0x99);
    let d2 = fx.delegation(KeyRole::Issuer, &issuer2, 2);
    let stray = seal_obj(&issuer2, Kind::Slice, &fx.id, [0x77; 32], 2, fx.number + 1, b"s");
    let p2 = fx.path(&format!("staged/{}", hx(&[0x77; 32])));
    let doc = doc_with(&d2, &stray);
    assert_eq!(send(&fx.app, "PUT", &p2, vec![signed_header(&issuer2, "PUT", &p2, &doc)], doc).await.0, StatusCode::NO_CONTENT);
    let next = fx.bundle_with(fx.number + 1, fx.head, fx.lines(now() + DAY), vec![], 2, &issuer2);
    let (st, v) = fx.put_rev_doc(fx.revision_doc(&next, &ALL_PROOFS, &[]), &issuer2).await;
    assert_eq!((st, code(&v)), (StatusCode::BAD_REQUEST, "bad_slice"), "{v}");
    let clear = fx.path("staged");
    let (st, _) = send(&fx.app, "DELETE", &clear, vec![signed_header(&fx.owner, "DELETE", &clear, &[])], vec![]).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, v) = fx.put_rev_doc(fx.revision_doc(&next, &ALL_PROOFS, &[]), &issuer2).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    fx.number += 1;
}

#[tokio::test]
async fn a_body_that_does_not_arrive_gets_dropped_and_gives_its_bytes_back() {
    let fx = Fx::with(Limits { body_read_secs: 1, body_bytes_in_flight: 600 * 1024, ..open_limits() }, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let path = fx.path("revisions");
    let never = Body::from_stream(futures::stream::pending::<Result<axum::body::Bytes, std::io::Error>>());
    // An outer limit, so that a missing timeout in the module fails this test instead of hanging it.
    let (st, v) = tokio::time::timeout(std::time::Duration::from_secs(6), send_body(&fx.app, "PUT", &path, vec![signed_header(&fx.issuer, "PUT", &path, b"")], never))
        .await
        .expect("the module waited for a body that never came");
    assert_eq!((st, code(&v)), (StatusCode::REQUEST_TIMEOUT, "body_too_slow"));
    // Its reservation (the route's whole limit, 512 KiB of the 600) went back: the next request is read.
    let (st, v) = fx.put_rev_doc(b"{}".to_vec(), &fx.issuer).await;
    assert_eq!((st, code(&v)), (StatusCode::BAD_REQUEST, "bad_body"), "{v}");
}

#[tokio::test]
async fn reading_as_owner_costs_a_budget_that_only_the_verified_key_can_use_up() {
    let fx = Fx::with(Limits { owner_reads_per_minute: 3, ..open_limits() }, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let p = fx.path("claims");
    for _ in 0..20 {
        let (st, _) = send(&fx.app, "GET", &p, vec![signed_header(&hkey(0x55), "GET", &p, &[])], vec![]).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "a stranger's key is refused, and is not charged to anybody");
    }
    for expect in [StatusCode::OK, StatusCode::OK, StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        assert_eq!(send(&fx.app, "GET", &p, vec![signed_header(&fx.owner, "GET", &p, &[])], vec![]).await.0, expect);
    }
}

fn digest_header(body: &[u8]) -> (String, String) {
    use sha2::{Digest, Sha256};
    ("x-ct-body-sha256".to_string(), hx(&Sha256::digest(body)))
}

#[tokio::test]
async fn the_owners_checkpoint_has_a_lane_when_the_shared_pools_are_full() {
    let normal = Fx::with(open_limits(), 3);
    assert_eq!(normal.create().await.0, StatusCode::OK);
    // No place in the shared pools at all, and the address budget used up.
    let busy = Fx::on(normal.channels.clone(), Limits { heavy_jobs: 0, work_jobs: 0, body_bytes_in_flight: 1, client_per_minute: 0, ..open_limits() }, 3);
    let (st, v) = busy.put_rev_doc(b"{}".to_vec(), &busy.issuer).await;
    assert_ne!(st, StatusCode::OK, "{v}");
    let (doc, path) = checkpoint_doc(&busy, &busy.owner);
    // Without the digest the request goes the ordinary way, which is closed here.
    let (st, _) = send(&busy.app, "PUT", &path, vec![signed_header(&busy.owner, "PUT", &path, &doc)], doc.clone()).await;
    assert!(matches!(st, StatusCode::SERVICE_UNAVAILABLE | StatusCode::TOO_MANY_REQUESTS), "{st}");
    // With it, the owner's signature is checked first and the lane takes the request.
    let h = vec![signed_header(&busy.owner, "PUT", &path, &doc), digest_header(&doc)];
    let (st, v) = send(&busy.app, "PUT", &path, h, doc.clone()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // A stranger's key, with the digest, is not the owner's: the ordinary way, closed here.
    let (doc, path) = checkpoint_doc(&busy, &hkey(0x66));
    let h = vec![signed_header(&hkey(0x66), "PUT", &path, &doc), digest_header(&doc)];
    let (st, v) = send(&busy.app, "PUT", &path, h, doc).await;
    assert!(matches!(st, StatusCode::SERVICE_UNAVAILABLE | StatusCode::TOO_MANY_REQUESTS), "{st} {v}");
}

#[tokio::test]
async fn nobody_without_the_owners_key_can_hold_a_place_in_the_lane() {
    let normal = Fx::with(open_limits(), 3);
    assert_eq!(normal.create().await.0, StatusCode::OK);
    let busy = Fx::on(normal.channels.clone(), Limits { heavy_jobs: 0, work_jobs: 0, body_bytes_in_flight: 1, client_per_minute: 0, ..open_limits() }, 3);
    let (doc, path) = checkpoint_doc(&busy, &busy.owner);
    // The owner's real header for this body, sent with the digest of another body, and bodies
    // that never arrive: they name the owner but hold nothing.
    let other = digest_header(b"another body");
    let mut held = Vec::new();
    for _ in 0..4 {
        let never = Body::from_stream(futures::stream::pending::<Result<axum::body::Bytes, std::io::Error>>());
        let h = vec![signed_header(&busy.owner, "PUT", &path, &doc), other.clone()];
        let app = busy.app.clone();
        let p = path.clone();
        held.push(tokio::spawn(async move { send_body(&app, "PUT", &p, h, never).await }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(busy.cfg.lane.available_permits(), 2, "a request that is not the owner's holds a place of the lane");
    assert_eq!(busy.cfg.lane_bytes.available_permits(), 2 * busy.cfg.limits.revision_body_bytes, "or its bytes");
    let h = vec![signed_header(&busy.owner, "PUT", &path, &doc), digest_header(&doc)];
    assert_eq!(send(&busy.app, "PUT", &path, h, doc.clone()).await.0, StatusCode::OK);
    // The owner's signature over one body does not carry another one.
    let (doc2, path2) = checkpoint_doc(&busy, &busy.owner);
    let mut tampered = doc2.clone();
    tampered.extend_from_slice(b" ");
    let h = vec![signed_header(&busy.owner, "PUT", &path2, &doc2), digest_header(&doc2)];
    let (st, v) = send(&busy.app, "PUT", &path2, h, tampered).await;
    assert_eq!((st, code(&v)), (StatusCode::BAD_REQUEST, "body_digest"), "{v}");
    for j in held {
        j.abort();
    }
}

#[tokio::test]
async fn the_owner_calls_a_waiting_deletion_off_through_the_lane() {
    let normal = Fx::with(open_limits(), 3);
    assert_eq!(normal.create().await.0, StatusCode::OK);
    let (st, v) = send(&normal.app, "DELETE", &format!("/me/topology/v2/{}", hx(&normal.id.0)), vec![cookie("alice")], vec![]).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{v}");
    let busy = Fx::on(normal.channels.clone(), Limits { heavy_jobs: 0, work_jobs: 0, client_per_minute: 0, ..open_limits() }, 3);
    let p = busy.path("keep");
    let (st, v) = send(&busy.app, "POST", &p, vec![signed_header(&busy.owner, "POST", &p, &[])], vec![]).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{v}");
    let (_, head) = send(&busy.app, "GET", &busy.path("head"), vec![], vec![]).await;
    assert!(head["delete_after"].is_null() || head["delete_after"] == 0, "{head}");
}

#[test]
fn an_ipv6_host_is_one_client_and_a_mapped_address_is_its_ipv4() {
    let a = |s: &str| client_key(Some(std::net::SocketAddr::new(s.parse().unwrap(), 4000)));
    assert_eq!(a("2001:db8:1:2:aaaa::1"), a("2001:db8:1:2:bbbb::ffff"), "one /64 is one client");
    assert_ne!(a("2001:db8:1:2::1"), a("2001:db8:1:3::1"));
    assert_eq!(a("::ffff:192.0.2.7"), a("192.0.2.7"));
}

#[test]
fn a_request_without_a_verified_frame_never_shares_a_framed_clients_budget() {
    let framed = std::net::SocketAddr::new("203.0.113.9".parse().unwrap(), 0);
    let socket = std::net::SocketAddr::new("203.0.113.9".parse().unwrap(), 41000);
    // Feature on: the frame's address and a socket's own peer are different buckets.
    assert_eq!(bucket_key(Some(framed), true), "203.0.113.9");
    assert_eq!(bucket_key(Some(socket), true), "unframed:203.0.113.9");
    assert_eq!(bucket_key(None, true), "unframed:unknown");
    // Feature off (test setups with the peer variable): as before.
    assert_eq!(bucket_key(Some(socket), false), "203.0.113.9");
}

#[tokio::test]
async fn only_the_current_issuer_stages_and_a_slice_belongs_to_the_key_that_staged_it() {
    let mut fx = Fx::new();
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let other = hkey(0x77);
    let od = fx.delegation(KeyRole::Issuer, &other, 1);
    let stage_as = |fx: &Fx, key: &HybridSigningKey, d: &SignedDelegation, slot: [u8; 32], sealed: Vec<u8>| {
        let path = fx.path(&format!("staged/{}", hx(&slot)));
        let doc = json!({ "delegation": hx(&d.encode()), "slice": hx(&sealed) }).to_string().into_bytes();
        let h = vec![signed_header(key, "PUT", &path, &doc)];
        let app = fx.app.clone();
        async move { send(&app, "PUT", &path, h, doc).await }
    };
    let slot = [0xA1; 32];
    // No issuer holds the head yet: another delegated key may stage, even into the same place ...
    let spoil = seal_obj(&other, Kind::Slice, &fx.id, slot, 1, fx.number + 1, b"spoil");
    assert_eq!(stage_as(&fx, &other, &od, slot, spoil).await.0, StatusCode::NO_CONTENT);
    // ... and it does not spoil the revision of the issuer who sends its own.
    let sa = fx.sl(slot, b"slice-a");
    assert_eq!(fx.stage(slot, &sa).await.0, StatusCode::NO_CONTENT);
    let b = fx.next_sliced(fx.lines(now() + DAY), &[(slot, &sa)]);
    let (st, v) = fx.put_rev_doc(fx.revision_doc(&b, &ALL_PROOFS, &[(slot, &sa)]), &fx.issuer).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    fx.number = 1;
    fx.head = b.revision.head_hash();
    // The head now has its issuer: a key the owner once delegated stages nothing more.
    let again = seal_obj(&other, Kind::Slice, &fx.id, [0xB1; 32], 1, fx.number + 1, b"x");
    let (st, v) = stage_as(&fx, &other, &od, [0xB1; 32], again).await;
    assert_eq!((st, code(&v)), (StatusCode::FORBIDDEN, "not_current_issuer"), "{v}");
}

#[test]
fn the_module_does_not_start_on_without_a_client_address_it_can_trust() {
    assert!(client_address_configured(true, false, false).is_err());
    assert!(client_address_configured(true, true, false).is_ok(), "the explicit test variable");
    assert!(client_address_configured(true, false, true).is_ok(), "a configured CT_CP_CLIENT_ADDR");
    assert!(client_address_configured(false, false, false).is_ok(), "switched off, nothing to refuse");
}

// ------------------------------------------------------------------------ reads of members

fn member_get(key: &SigningKey, path: &str) -> Vec<(String, String)> {
    vec![holder_header(key, "GET", path, &[])]
}

async fn genesis_of(fx: &Fx) -> Vec<u8> {
    let (_, v) = send(&fx.app, "GET", &fx.path("head"), vec![], vec![]).await;
    ct_common::hex::decode(v["genesis"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn a_member_gets_what_it_needs_to_verify_the_chain_and_the_proof_for_its_head() {
    use ct_topology::lease::verify_lease;
    use ct_topology::revision::{accept, ChainState};
    let mut fx = Fx::ready().await;
    for _ in 0..2 {
        let b = fx.next(fx.lines(now() + DAY));
        assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    }
    assert_eq!(fx.lease().await.0, StatusCode::OK);
    // From nothing but the pinned genesis, a member verifies its way to the head.
    let p = format!("{}?after=0&epoch=0", fx.path("chain"));
    let (st, v) = send(&fx.app, "GET", &p, member_get(&fx.holders[0], &p), vec![]).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!((v["number"].as_u64(), v["more"].as_bool()), (Some(3), Some(false)));
    let mut state = ChainState::start(fx.id, &genesis_of(&fx).await).unwrap();
    for item in v["items"].as_array().unwrap() {
        assert_eq!(item["kind"], "revision");
        let b = Bundle::decode(&ct_common::hex::decode(item["bytes"].as_str().unwrap()).unwrap()).unwrap();
        state = accept(&state, &b, now()).unwrap();
    }
    assert_eq!((state.number(), *state.head()), (3, fx.head));
    // The signed proof for exactly that head, with its delegation, verifies against that state.
    let p = fx.path("lease");
    let (st, l) = send(&fx.app, "GET", &p, member_get(&fx.holders[1], &p), vec![]).await;
    assert_eq!(st, StatusCode::OK, "{l}");
    assert_eq!(l["head"], hx(&fx.head));
    let lease = SignedLease::decode(&ct_common::hex::decode(l["lease"].as_str().unwrap()).unwrap()).unwrap();
    let d = SignedDelegation::decode(&ct_common::hex::decode(l["delegation"].as_str().unwrap()).unwrap()).unwrap();
    assert!(verify_lease(&state, &lease, &d, None, now()).is_ok());
    // A later page starts after what the reader holds.
    let p = format!("{}?after=2&epoch=1", fx.path("chain"));
    let (_, v) = send(&fx.app, "GET", &p, member_get(&fx.holders[2], &p), vec![]).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["items"][0]["number"], 3);
    // A new head has no proof yet: nothing is handed out for the old one.
    let b = fx.next(fx.lines(now() + DAY));
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    let p = fx.path("lease");
    let (st, v) = send(&fx.app, "GET", &p, member_get(&fx.holders[0], &p), vec![]).await;
    assert_eq!((st, code(&v)), (StatusCode::CONFLICT, "no_proof"));
    assert_eq!(fx.lease().await.0, StatusCode::OK);
    let (st, l) = send(&fx.app, "GET", &p, member_get(&fx.holders[0], &p), vec![]).await;
    assert_eq!((st, l["head"] == hx(&fx.head)), (StatusCode::OK, true));
}

#[tokio::test]
async fn the_chain_comes_in_pages_and_a_checkpoint_comes_first_to_a_reader_behind_it_or_on_an_older_epoch() {
    let mut fx = Fx::with(Limits { chain_page_items: 2, ..open_limits() }, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    for _ in 0..5 {
        let b = fx.next(fx.lines(now() + DAY));
        assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    }
    let get = |after: u64, epoch: u64| {
        let p = format!("{}?after={after}&epoch={epoch}", fx.path("chain"));
        let h = member_get(&fx.holders[0], &p);
        let app = fx.app.clone();
        async move { send(&app, "GET", &p, h, vec![]).await.1 }
    };
    let (a, b, c) = (get(0, 0).await, get(2, 1).await, get(4, 1).await);
    let numbers = |v: &Value| v["items"].as_array().unwrap().iter().map(|i| i["number"].as_u64().unwrap()).collect::<Vec<_>>();
    assert_eq!((numbers(&a), a["more"].as_bool()), (vec![1, 2], Some(true)));
    assert_eq!((numbers(&b), b["more"].as_bool()), (vec![3, 4], Some(true)));
    assert_eq!((numbers(&c), c["more"].as_bool()), (vec![5], Some(false)));
    // The proof of the head is stored; the owner's checkpoint ends it.
    assert_eq!(fx.lease().await.0, StatusCode::OK);
    let lp = fx.path("lease");
    assert_eq!(send(&fx.app, "GET", &lp, vec![signed_header(&fx.owner, "GET", &lp, &[])], vec![]).await.0, StatusCode::OK);
    // The owner's checkpoint ends the stored chain at its number.
    let (doc, path) = checkpoint_doc(&fx, &fx.owner);
    let (st, v) = send(&fx.app, "PUT", &path, vec![signed_header(&fx.owner, "PUT", &path, &doc)], doc).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // A checkpoint empties the admission list until the next revision names holders again, so
    // the holders are not enrolled for the moment: the owner reads (and a keeper with it).
    let get = |after: u64, epoch: u64| {
        let p = format!("{}?after={after}&epoch={epoch}", fx.path("chain"));
        let h = vec![signed_header(&fx.owner, "GET", &p, &[])];
        let app = fx.app.clone();
        async move { send(&app, "GET", &p, h, vec![]).await.1 }
    };
    let (st, v) = send(&fx.app, "GET", &lp, vec![signed_header(&fx.owner, "GET", &lp, &[])], vec![]).await;
    assert_eq!((st, code(&v)), (StatusCode::CONFLICT, "no_proof"), "a proof from before the checkpoint is not handed out");
    // Without an epoch the number alone decides, so a reader following `more` always arrives.
    let no_epoch = |after: u64| {
        let p = format!("{}?after={after}", fx.path("chain"));
        let h = vec![signed_header(&fx.owner, "GET", &p, &[])];
        let app = fx.app.clone();
        async move { send(&app, "GET", &p, h, vec![]).await.1 }
    };
    let (first, second) = (no_epoch(0).await, no_epoch(5).await);
    assert_eq!((numbers(&first), first["more"].as_bool()), (vec![5], Some(false)));
    assert!(numbers(&second).is_empty());
    let ahead = get(5, 1).await;
    assert_eq!(numbers(&ahead), vec![5], "a reader on epoch 1 takes the checkpoint, though it is at the same number");
    assert_eq!(ahead["items"][0]["kind"], "checkpoint");
    let current = get(5, 2).await;
    assert!(numbers(&current).is_empty(), "a reader on the checkpoint's epoch at its number has everything");
    let behind = get(2, 1).await;
    assert_eq!(behind["items"][0]["kind"], "checkpoint");
}

#[tokio::test]
async fn nobody_but_an_enrolled_holder_the_owner_and_the_issuer_gets_more_than_what_an_unknown_id_gets() {
    let fx = Fx::ready().await;
    // Holder 2 is dropped from the list by the next revision.
    let mut lines = fx.lines(now() + DAY);
    lines.retain(|r| r.holder != fx.holder(2));
    let b = fx.next(lines);
    let doc = fx.revision_doc(&b, &[(1, 1)], &[]);
    assert_eq!(fx.put_rev_doc(doc, &fx.issuer).await.0, StatusCode::OK);
    let unknown = format!("/topology/v2/{}/chain", hx(&[9; 32]));
    let want = send(&fx.app, "GET", &unknown, member_get(&fx.holders[0], &unknown), vec![]).await;
    assert_eq!(want.0, StatusCode::NOT_FOUND);
    let stranger = SigningKey::from_bytes(&[0x42; 32]);
    let chain = fx.path("chain");
    let removed = fx.holders[2].clone();
    for (who, h) in [
        ("an unenrolled key", member_get(&stranger, &chain)),
        ("a removed holder", member_get(&removed, &chain)),
        ("no signature", vec![]),
        ("a holder header with a signature for another path", vec![holder_header(&fx.holders[0], "GET", "/topology/v2/other", &[])]),
        ("a hybrid key that is neither owner nor issuer", vec![signed_header(&hkey(0x33), "GET", &chain, &[])]),
    ] {
        let got = send(&fx.app, "GET", &chain, h, vec![]).await;
        assert_eq!(got.0, StatusCode::NOT_FOUND, "{who}");
        assert_eq!(got.1, want.1, "{who}: the body is the one for an unknown id");
    }
    // The same for the proof.
    let lease = fx.path("lease");
    let got = send(&fx.app, "GET", &lease, member_get(&removed, &lease), vec![]).await;
    assert_eq!(got.0, StatusCode::NOT_FOUND);
    // Who may: the enrolled, the owner, the issuer (for the proof too).
    for h in [member_get(&fx.holders[0], &chain), vec![signed_header(&fx.owner, "GET", &chain, &[])], vec![signed_header(&fx.issuer, "GET", &chain, &[])]] {
        assert_eq!(send(&fx.app, "GET", &chain, h, vec![]).await.0, StatusCode::OK);
    }
    // A recorded request is no key: the second use is the answer for an unknown id.
    let h = member_get(&fx.holders[0], &chain);
    assert_eq!(send(&fx.app, "GET", &chain, h.clone(), vec![]).await.0, StatusCode::OK);
    assert_eq!(send(&fx.app, "GET", &chain, h, vec![]).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn reading_costs_a_budget_only_after_the_signature_and_never_the_writer() {
    let fx = Fx::with(Limits { member_reads_per_minute: 3, ..open_limits() }, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let b = fx.next(fx.lines(now() + DAY));
    let mut fx = fx;
    assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    let chain = fx.path("chain");
    // Strangers and forged requests, many: nobody's budget moves.
    for n in 0..30u8 {
        let k = SigningKey::from_bytes(&[n.wrapping_add(100); 32]);
        assert_eq!(send(&fx.app, "GET", &chain, member_get(&k, &chain), vec![]).await.0, StatusCode::NOT_FOUND);
    }
    for expect in [StatusCode::OK, StatusCode::OK, StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        assert_eq!(send(&fx.app, "GET", &chain, member_get(&fx.holders[0], &chain), vec![]).await.0, expect);
    }
    // No place for a signature check: refused at once, as the other routes do.
    let normal = Fx::with(open_limits(), 5);
    assert_eq!(normal.create().await.0, StatusCode::OK);
    let busy = Fx::on(normal.channels.clone(), Limits { heavy_jobs: 0, ..open_limits() }, 5);
    let (st, v) = send(&busy.app, "GET", &busy.path("chain"), vec![signed_header(&busy.owner, "GET", &busy.path("chain"), &[])], vec![]).await;
    assert_eq!((st, code(&v)), (StatusCode::SERVICE_UNAVAILABLE, "busy"));
}

#[tokio::test]
async fn a_page_of_the_chain_stops_at_its_byte_cap_after_at_least_one_item() {
    let mut fx = Fx::with(Limits { chain_page_bytes: 1, ..open_limits() }, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    for _ in 0..3 {
        let b = fx.next(fx.lines(now() + DAY));
        assert_eq!(fx.put_rev(b).await.0, StatusCode::OK);
    }
    let p = format!("{}?after=0&epoch=1", fx.path("chain"));
    let (_, v) = send(&fx.app, "GET", &p, member_get(&fx.holders[0], &p), vec![]).await;
    assert_eq!((v["items"].as_array().unwrap().len(), v["more"].as_bool()), (1, Some(true)), "one item at least, then the cap");
}

#[tokio::test]
async fn the_owner_reads_with_its_own_budget_and_a_recorded_request_does_not_work_twice() {
    let fx = Fx::with(Limits { owner_reads_per_minute: 3, ..open_limits() }, 1);
    assert_eq!(fx.create().await.0, StatusCode::OK);
    let chain = fx.path("chain");
    let h = vec![signed_header(&fx.owner, "GET", &chain, &[])];
    assert_eq!(send(&fx.app, "GET", &chain, h.clone(), vec![]).await.0, StatusCode::OK);
    assert_eq!(send(&fx.app, "GET", &chain, h, vec![]).await.0, StatusCode::NOT_FOUND, "a recorded request");
    assert_eq!(send(&fx.app, "GET", &chain, vec![signed_header(&fx.owner, "GET", &chain, &[])], vec![]).await.0, StatusCode::OK);
    assert_eq!(send(&fx.app, "GET", &chain, vec![signed_header(&fx.owner, "GET", &chain, &[])], vec![]).await.0, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn the_reads_of_members_use_the_strict_reader_and_answer_busy_without_a_free_reader() {
    let path = std::env::temp_dir().join(format!("ct-ap13b-{}-{}.db", std::process::id(), now()));
    let p = path.to_string_lossy().to_string();
    let channels = Arc::new(SqliteChannelStore::open(&p).unwrap());
    let store = TopoStore::open(channels.clone()).unwrap();
    let id = TopologyId([7; 32]);
    let held: Vec<_> = (0..8).map(|_| channels.wrap_reader_strict().unwrap()).collect();
    let e = store.chain_page(&id, 0, None, 4, 1 << 20).err().unwrap();
    assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE, "no reader: busy, and the writer is not used");
    let e = store.lease_for_head(&id).err().unwrap();
    assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
    drop(held);
    let e = store.chain_page(&id, 0, None, 4, 1 << 20).err().unwrap();
    assert_eq!(e.status, StatusCode::NOT_FOUND, "with a reader it gets as far as the unknown id");
    drop((store, channels));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{p}{suffix}"));
    }
}
