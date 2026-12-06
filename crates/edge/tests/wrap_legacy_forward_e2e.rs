//! ct-wrap, profile `legacy-forward`: the edge's admission against a real control plane.
//!
//! One process, both sides for real: the control plane's channel store with the profile's
//! own methods and its edge-facing router (`/internal/channel/authorize`,
//! `/internal/channel/grant-revoked`) on a local TCP port, and the edge's
//! [`ChannelAuthorizer`], its control-plane revocation source and its admission
//! ([`read_channel_join_on_stream`]) talking to it over HTTP. What the unit tests on either
//! side cannot show is that the two agree: on the `profile` field, on which digest a
//! revocation names, on what a member row alone is worth.
//!
//! An integration test (its own process) on purpose: the edge's revocation source and its
//! profile table are process-wide.
//!
//! Needs the crate feature `ct-wrap`, which this crate's tests always have (the self
//! dev-dependency in Cargo.toml).
#![cfg(feature = "ct-wrap")]

use std::sync::Arc;
use std::time::Duration;

use ct_common::channel::{
    member_noise_attest_bytes, ChannelGrant, ChannelId, ChannelJoinRequest, Direction, Rights, SignedChannelGrant,
    CHANNEL_ENDPOINT_RELAY_ONLY,
};
use ct_common::ctwrap::channel_id::{
    edge_ca_list_hash, ManifestBody, PolicyFlags, ServiceProto, WrapChannelDescriptor, WrapManifest, WrapService,
};
use ct_common::ctwrap::e2e::SUITE_ID_E2E1;
use ct_common::ctwrap::grant::{ChannelGrantV2, SignedChannelGrantV2};
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::join::WrapJoinRequest;
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_control_plane::storage::{SqliteChannelStore, SqliteTopologyStore};
use ct_edge::channel_authorize::ChannelAuthorizer;
use ct_edge::channel_broker::{authorize_channel_pair, read_channel_join_on_stream};
use ct_edge::serve::ChannelMemberResolver;
use ct_edge::wrap_admission::{revocation_digest, ticket_operator};
use ed25519_dalek::{Signer, SigningKey};
use rand::SeedableRng;
use tokio::io::{split, AsyncReadExt, AsyncWriteExt};

const OWNER: &str = "alice";
const ADMIN: [u8; 32] = [0x7a; 32];

struct Member {
    holder: SigningKey,
    noise: [u8; 32],
    mlkem: MlKemKeypair,
}

impl Member {
    fn new(seed: u8) -> Self {
        Self { holder: SigningKey::from_bytes(&[seed; 32]), noise: [seed ^ 0x55; 32], mlkem: MlKemKeypair::from_seed(&[seed; 64]) }
    }
    fn pk(&self) -> [u8; 32] {
        self.holder.verifying_key().to_bytes()
    }
}

struct Service {
    operator: HybridSigningKey,
    descriptor: WrapChannelDescriptor,
    manifest: WrapManifest,
    rng: rand::rngs::StdRng,
}

impl Service {
    fn new(seed: u8, provider: &Member) -> Self {
        let operator = HybridSigningKey::from_secret_bytes(&[seed; 64]);
        let edge_cas = vec![b"test-edge-ca-der".to_vec()];
        let descriptor = WrapChannelDescriptor {
            operator: operator.public().clone(),
            suite: SUITE_ID_E2E1,
            policy: PolicyFlags::legacy_forward(false),
            holder: provider.pk(),
            noise: provider.noise,
            mlkem: provider.mlkem.public().clone(),
            edge_ca_hash: edge_ca_list_hash(&edge_cas),
            salt: [seed.wrapping_add(4); 32],
        };
        let mut rng = rand::rngs::StdRng::from_seed([seed; 32]);
        let body = ManifestBody {
            serial: 1,
            issued_at: 1_000,
            cp_url: "https://cp.example".to_string(),
            edges: vec!["edge.example:443".to_string()],
            edge_cas,
            services: vec![WrapService { name: "ssh".to_string(), proto: ServiceProto::Tcp, port: 2222 }],
        };
        let manifest = WrapManifest::sign(descriptor.clone(), body, &operator, &mut rng).expect("manifest");
        Self { operator, descriptor, manifest, rng }
    }

    fn id(&self) -> ChannelId {
        self.descriptor.channel_id()
    }

    fn grant(&mut self, signer: Option<&HybridSigningKey>, m: &Member, direction: Direction, expires_at: u64) -> SignedChannelGrantV2 {
        let claims = ChannelGrantV2 {
            base: ChannelGrant {
                channel: self.id(),
                holder: m.pk(),
                direction,
                rights: Rights::ReadWrite,
                delegable: false,
                expires_at,
            },
            noise_pubkey: m.noise,
            holder_mlkem: m.mlkem.public().clone(),
        };
        SignedChannelGrantV2::sign(claims, signer.unwrap_or(&self.operator), &mut self.rng).expect("grant")
    }

    fn attestation(&self, m: &Member) -> [u8; 64] {
        m.holder.sign(&member_noise_attest_bytes(&self.id(), &m.pk(), &m.noise)).to_bytes()
    }

    fn join(&self, grant: SignedChannelGrantV2) -> Vec<u8> {
        WrapJoinRequest { grant, descriptor: self.descriptor.clone(), endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string() }
            .frame()
            .expect("frame")
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn frame_v1(req: &ChannelJoinRequest) -> Vec<u8> {
    let body = req.encode();
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

/// Run one admission against the edge's real authorizer. `Ok` carries what leaves admission.
async fn admit(
    authorizer: &Arc<ChannelAuthorizer>,
    frame: Vec<u8>,
    holder: &SigningKey,
) -> Result<(ChannelJoinRequest, [u8; 32]), String> {
    let (client_end, server_end) = tokio::io::duplex(32 * 1024);
    let (srv_r, srv_w) = split(server_end);
    let authorizer = authorizer.clone();
    let server = tokio::spawn(async move {
        let observed: std::net::SocketAddr = "203.0.113.50:40001".parse().unwrap();
        // The same closure shape the edge's listeners hand to the admission (serve.rs).
        let authorize = move |c: ChannelId, h: [u8; 32]| {
            let authorizer = authorizer.clone();
            async move { authorizer.resolve_member(c, h).await }
        };
        match read_channel_join_on_stream(srv_w, srv_r, observed, unix_now(), Duration::from_secs(15), &authorize).await {
            Ok((mut send, _recv, req, op, _n, _a, _o)) => {
                send.write_all(b"OK").await.expect("ack");
                send.shutdown().await.expect("shutdown");
                Ok((req, op))
            }
            Err(e) => Err(e.to_string()),
        }
    });
    let (mut cli_r, mut cli_w) = split(client_end);
    cli_w.write_all(&frame).await.expect("write join");
    let mut challenge = [0u8; 32];
    if cli_r.read_exact(&mut challenge).await.is_ok() {
        let _ = cli_w.write_all(&holder.sign(&challenge).to_bytes()).await;
        let mut rest = Vec::new();
        let _ = cli_r.read_to_end(&mut rest).await;
    }
    server.await.expect("server task")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_edge_admits_a_legacy_forward_member_on_the_operators_grant_v2_and_on_nothing_else() {
    // ----- the control plane -----
    let channels = Arc::new(SqliteChannelStore::open_in_memory().expect("store"));
    let topologies = Arc::new(SqliteTopologyStore::open_in_memory().expect("topologies"));
    let app = ct_control_plane::service::internal_channel_authorize_router(channels.clone(), topologies, ADMIN);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let cp_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // ----- the edge's side of the link, as `run_edge` sets it up -----
    ct_edge::grant_revocation::install_control_plane(&cp_url, &ADMIN);
    assert!(ct_edge::grant_revocation::source_installed());
    let authorizer = Arc::new(ChannelAuthorizer::new(&cp_url, &ADMIN));

    // ----- a service: provider and one user, registered the way `expose` does -----
    let now = unix_now();
    let (provider, user) = (Member::new(0x11), Member::new(0x12));
    let mut svc = Service::new(0x10, &provider);
    let channel = svc.id();
    svc.manifest.verify(&channel, None).expect("manifest");
    channels.wrap_register(&svc.manifest, OWNER, 100, now).expect("register");
    let provider_grant = svc.grant(None, &provider, Direction::Accept, now + 3_600);
    let user_grant = svc.grant(None, &user, Direction::Initiate, now + 3_600);
    assert!(channels.wrap_add_member(&channel, OWNER, &provider_grant, &svc.attestation(&provider), now).unwrap());
    assert!(channels.wrap_add_member(&channel, OWNER, &user_grant, &svc.attestation(&user), now).unwrap());

    // 1. Both members are admitted with their grant v2 and pair.
    let (p_ticket, p_op) =
        admit(&authorizer, svc.join(provider_grant.clone()), &provider.holder).await.expect("provider admitted");
    let (u_ticket, u_op) = admit(&authorizer, svc.join(user_grant.clone()), &user.holder).await.expect("user admitted");
    assert_eq!((p_op, u_op), (ticket_operator(), ticket_operator()));
    assert_eq!(revocation_digest(&u_ticket.grant), user_grant.digest());
    let pairing = authorize_channel_pair(&u_op, &u_ticket.grant, &p_ticket.grant, unix_now()).expect("pair");
    assert_eq!(pairing.channel, channel);

    // 2. Gate G20: a member row and nothing else. The classic member API writes exactly
    //    that (holder + Noise key, no grant); so does anyone with access to the database.
    let attacker = Member::new(0x66);
    let attacker_key = HybridSigningKey::from_secret_bytes(&[0x66; 64]);
    assert!(channels.add_member(&channel, OWNER, &attacker.pk(), &attacker.noise, &svc.attestation(&attacker)).unwrap());
    assert!(channels.is_member(&channel, &attacker.pk()).unwrap(), "the control plane calls it a member");

    // 2a. A grant v2 the attacker signed itself.
    let forged = svc.grant(Some(&attacker_key), &attacker, Direction::Initiate, now + 3_600);
    let err = admit(&authorizer, svc.join(forged), &attacker.holder).await.expect_err("forged grant v2");
    assert!(err.contains("grant v2 rejected"), "{err}");

    // 2b. A grant v1 under an Ed25519 key of its own choosing. Even a grant v1 under the
    //     operator's real Ed25519 half would be refused the same way: the profile takes v2 only.
    let v1_key = SigningKey::from_bytes(&[0x67; 32]);
    let claims = ChannelGrant {
        channel,
        holder: attacker.pk(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: now + 3_600,
    };
    let v1 = ChannelJoinRequest {
        grant: SignedChannelGrant { signature: v1_key.sign(&claims.signing_bytes()).to_bytes(), grant: claims },
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };
    let err = admit(&authorizer, frame_v1(&v1), &attacker.holder).await.expect_err("grant v1");
    assert!(err.contains("grant v1 cannot authorize a member of a legacy-forward channel"), "{err}");

    // 2c. Another member's genuine grant, presented by the attacker: the holder key in the
    //     grant must answer the challenge.
    let err = admit(&authorizer, svc.join(user_grant.clone()), &attacker.holder).await.expect_err("stolen grant");
    assert!(err.contains("possession"), "{err}");

    // 3. A classic channel on the same control plane is served exactly as before, and a
    //    grant v2 gets nobody into it.
    let classic = ChannelId([0xC1; 32]);
    let classic_op = SigningKey::from_bytes(&[0x21; 32]);
    let legacy = Member::new(0x22);
    assert!(channels.register_channel(&classic, &classic_op.verifying_key().to_bytes(), OWNER).unwrap());
    assert!(channels.add_member(&classic, OWNER, &legacy.pk(), &legacy.noise, &[0u8; 64]).unwrap());
    let claims = ChannelGrant {
        channel: classic,
        holder: legacy.pk(),
        direction: Direction::Both,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: now + 3_600,
    };
    let v1 = ChannelJoinRequest {
        grant: SignedChannelGrant { signature: classic_op.sign(&claims.signing_bytes()).to_bytes(), grant: claims },
        endpoint: "203.0.113.9:6021".to_string(),
    };
    let (req, op) = admit(&authorizer, frame_v1(&v1), &legacy.holder).await.expect("classic member admitted");
    assert_eq!(op, classic_op.verifying_key().to_bytes(), "with the operator key, as before");
    assert_eq!(req, v1, "and the request leaves admission untouched");

    // A service whose id is registered as a classic channel only: its grant v2 is refused.
    let other_provider = Member::new(0x31);
    let mut other = Service::new(0x30, &other_provider);
    assert!(channels.register_channel(&other.id(), other.descriptor.operator.ed25519(), OWNER).unwrap());
    let g = other.grant(None, &other_provider, Direction::Accept, now + 3_600);
    assert!(channels.add_member(&other.id(), OWNER, &other_provider.pk(), &other_provider.noise, &[0u8; 64]).unwrap());
    let err = admit(&authorizer, other.join(g), &other_provider.holder).await.expect_err("no profile");
    assert!(err.contains("registered with profile legacy-forward"), "{err}");

    // 4. Revocation. The owner revokes the user's grant v2 (list only, the member row stays,
    //    so the refusal below is the list's doing). The edge reuses a "not revoked" answer
    //    for five seconds; after that the same grant is refused, definitively.
    let exp = user_grant.grant.base.expires_at;
    channels.revoke_grant(&channel, &user_grant.digest(), exp, unix_now()).expect("revoke");
    tokio::time::sleep(Duration::from_millis(5_300)).await;
    let err = admit(&authorizer, svc.join(user_grant.clone()), &user.holder).await.expect_err("revoked");
    assert!(err.contains("revoked"), "{err}");
    admit(&authorizer, svc.join(provider_grant.clone()), &provider.holder).await.expect("the provider is not affected");

    // 5. The full revocation the portal and the API perform: grant listed and member removed.
    assert_eq!(
        channels.wrap_revoke_member(&channel, OWNER, &provider.pk(), unix_now()).expect("revoke member"),
        Some(Some(provider_grant.digest()))
    );
    assert!(admit(&authorizer, svc.join(provider_grant), &provider.holder).await.is_err(), "gone for good");
}
