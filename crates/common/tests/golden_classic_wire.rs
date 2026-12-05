//! Golden transcript of the CLASSIC wire (ct-wrap protection rule "v2 regression").
//!
//! ct-wrap adds a hybrid end-to-end suite (`ct_common::ctwrap`). Every channel that is not a
//! ct-wrap channel -- existing channels, the mesh plane, the Praktikum paths -- must keep
//! producing exactly the bytes it produced before. This file pins that.
//!
//! The fixture `tests/fixtures/classic_wire_v1.txt` was written by THIS test file, run with
//! `CT_GOLDEN_BLESS=1` on an untouched checkout of `main` (10795f8), before any ct-wrap code
//! existed (it uses nothing of `ct_common::ctwrap`, so it compiles there as it is). On every later commit the test recomputes all values and compares them byte for
//! byte.
//!
//! What is pinned, and how:
//!
//! 1. **Reference transcripts.** `Noise_IK` handshakes built with the crate's own
//!    [`ct_common::noise::NOISE_PARAMS`], fixed static and fixed ephemeral keys, and the three
//!    message-1 payloads the classic paths send (empty, capability offer, direct-connect
//!    token). Message 1, message 2, the handshake hash and the first transport record in each
//!    direction are compared with the fixture. This fails if the pattern constant, the `snow`
//!    version in `Cargo.lock`, or a primitive changes.
//!
//! 2. **The real entry points against the fixture.** The production functions
//!    (`a2a_respond*`, `a2a_initiate*`, `noise::origin_handshake`, `origin_handshake_any`,
//!    `client_handshake`) draw their ephemeral key from the operating system, so their output
//!    cannot be compared with a constant directly. Instead:
//!    - the real responder is fed the fixture's message-1 bytes, with no frame before them.
//!      It must accept them, learn the fixture initiator's static key, and answer with exactly
//!      one frame of the fixture's message-2 length, which the reference initiator (same fixed
//!      keys as in the fixture) decrypts to the expected payload;
//!    - the real initiator must write exactly one frame of the fixture's message-1 length
//!      and nothing before it, and the reference responder must decrypt it to the expected
//!      payload and static key.
//!
//!    A Noise message is the sender's ephemeral public key followed by AEAD ciphertexts whose
//!    key, nonce and associated data are fixed by the transcript. For a given key, nonce,
//!    associated data and plaintext there is exactly one ciphertext that verifies. So a
//!    reference peer on the pre-change transcript (no prologue, no PSK, the classic pattern
//!    name) decrypting the real message proves the real message is byte-identical to what
//!    `main` produces for the same ephemeral key. A preamble, a prologue or a different
//!    pattern would fail here.
//!
//! 3. **v1 formats.** Grant v1, invitation v1, the noise attestation v1 preimage, the redeem
//!    and revoke preimages and the link channel id, all with fixed keys (Ed25519 signatures
//!    are deterministic).
//!
//! 4. **The classic formats next to the ones ct-wrap extends.** Grant v2 at the edge and the
//!    revocation recheck sit right beside these, so they are pinned too: the join request an
//!    agent presents to the edge (`ChannelJoinRequest::encode`), the grant-status and
//!    channel-leave preimages, the membership staple (preimage and wire), every refusal frame
//!    of the closed vocabulary, the phase preamble bytes, the pipeline-role channel id and the
//!    topology-operator binding preimage.
//!
//! 5. **Delivery v2 records.** The real [`ct_common::delivery::noise_pump_v2`] runs on the
//!    reference transcript's transport keys; the DATA, FIN and FIN_ACK frames it writes are
//!    compared byte for byte (fixed keys and nonces 0, 1, 2 make them constants).
//!
//! 6. **The tunnel and mesh plane.** What `ct-client`, the edge and the relay-to-direct
//!    upgrade put on the wire, pinned before the strand `ct-wrap/mesh` touches that plane:
//!    - the credential `ct-cred:v1` that admits a `ct-client` tunnel at the edge (signing
//!      bytes and wire, fixed issuer key);
//!    - the capability wire (`token ‖ origin ‖ len ‖ edge address`) and the direct-connect
//!      token payload;
//!    - the record of the v1 pump [`ct_common::noise::noise_pump`] (the bytes themselves, no
//!      tag);
//!    - the DATA, CONTROL and CUTOVER records of the real
//!      [`ct_common::noise::noise_pump_multiplexed`] on the relay session and its DATA and
//!      CONTROL records on the direct session after the cutover. The same run feeds the pump
//!      a CONTROL, a DATA and a CUTOVER record written by hand, so the tags are pinned in both
//!      directions;
//!    - `client_handshake_for` (in `mesh_builders_stay_on_the_classic_transcript`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use ct_common::a2a::{
    a2a_initiate, a2a_initiate_with_caps, a2a_recv, a2a_respond, a2a_respond_verified, a2a_respond_verified_with_caps,
    a2a_respond_with_peer_key, a2a_send,
};
use ct_common::channel::{
    channel_id_for_link, channel_id_for_pipeline_role, channel_leave_signing_bytes, encode_channel_refusal,
    grant_revoke_signing_bytes, grant_status_signing_bytes, invitation_redeem_bytes,
    invitation_redeem_challenge_bytes, member_noise_attest_bytes, topology_operator_binding_bytes, verify_invitation,
    verify_member_noise_attestation, verify_stateless, ChannelGrant, ChannelId, ChannelInvitation, ChannelJoinRequest,
    Direction, MembershipStaple, Rights, SignedChannelGrant, SignedChannelInvitation, CHANNEL_ENDPOINT_RELAY_ONLY,
    CHANNEL_REFUSAL_CATEGORIES,
};
use ct_common::channel_wire::{PHASE_MARKER_RELAY, PHASE_MARKER_RENDEZVOUS, PHASE_PREAMBLE_MAGIC};
use ct_common::credential::{Credential, SignedCredential};
use ct_common::delivery::{noise_pump_v2, FinReason, SessionCaps};
use ct_common::noise::{
    client_handshake, client_handshake_for, direct_handshake_payload, frame, noise_pump, noise_pump_multiplexed,
    origin_handshake, origin_handshake_any, read_frame, PumpControl, CONTROL_IN_CHANNEL_BOUND,
    DIRECT_HS_PAYLOAD_TOKEN_V1, DIRECT_HS_PAYLOAD_TOKEN_V1_LEN, NOISE_PARAMS,
};
use ct_common::{AgentId, Capability, OriginIdentity, RoutingToken, TenantId};
use ed25519_dalek::{Signer, SigningKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const I_STATIC: [u8; 32] = [0x11; 32];
const R_STATIC: [u8; 32] = [0x22; 32];
const I_EPHEMERAL: [u8; 32] = [0x33; 32];
const R_EPHEMERAL: [u8; 32] = [0x44; 32];

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

fn hex(b: &[u8]) -> String {
    ct_common::hex::encode(b)
}

/// The three message-1 payloads the classic paths send, with the message-2 payload that
/// answers each.
fn scenarios() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    vec![
        ("empty", Vec::new(), Vec::new()),
        ("caps", SessionCaps::DELIVERY_ACK.to_payload(), SessionCaps::DELIVERY_ACK.to_payload()),
        ("direct_token", direct_handshake_payload(&RoutingToken([0x5a; 32])).to_vec(), Vec::new()),
    ]
}

fn reference_initiator() -> snow::HandshakeState {
    snow::Builder::new(NOISE_PARAMS.parse().unwrap())
        .local_private_key(&I_STATIC)
        .remote_public_key(&x25519_public(&R_STATIC))
        .fixed_ephemeral_key_for_testing_only(&I_EPHEMERAL)
        .build_initiator()
        .unwrap()
}

fn reference_responder() -> snow::HandshakeState {
    snow::Builder::new(NOISE_PARAMS.parse().unwrap())
        .local_private_key(&R_STATIC)
        .fixed_ephemeral_key_for_testing_only(&R_EPHEMERAL)
        .build_responder()
        .unwrap()
}

struct Transcript {
    msg1: Vec<u8>,
    msg2: Vec<u8>,
    hash: Vec<u8>,
    transport_i2r: Vec<u8>,
    transport_r2i: Vec<u8>,
}

/// Run the reference handshake for one scenario with fixed keys.
fn reference_transcript(payload1: &[u8], payload2: &[u8]) -> Transcript {
    let mut i = reference_initiator();
    let mut r = reference_responder();
    let mut buf = vec![0u8; 4096];
    let mut tmp = vec![0u8; 4096];
    let n = i.write_message(payload1, &mut buf).unwrap();
    let msg1 = buf[..n].to_vec();
    let m = r.read_message(&msg1, &mut tmp).unwrap();
    assert_eq!(&tmp[..m], payload1);
    let n = r.write_message(payload2, &mut buf).unwrap();
    let msg2 = buf[..n].to_vec();
    let m = i.read_message(&msg2, &mut tmp).unwrap();
    assert_eq!(&tmp[..m], payload2);
    let hash = i.get_handshake_hash().to_vec();
    assert_eq!(hash, r.get_handshake_hash());
    let mut it = i.into_transport_mode().unwrap();
    let mut rt = r.into_transport_mode().unwrap();
    let n = it.write_message(b"golden i2r", &mut buf).unwrap();
    let transport_i2r = buf[..n].to_vec();
    let n = rt.write_message(b"golden r2i", &mut buf).unwrap();
    let transport_r2i = buf[..n].to_vec();
    Transcript { msg1, msg2, hash, transport_i2r, transport_r2i }
}

/// Everything this file pins, as `key -> hex`.
fn compute_golden() -> BTreeMap<String, String> {
    let mut g = BTreeMap::new();
    g.insert("noise.params".into(), hex(NOISE_PARAMS.as_bytes()));
    g.insert("noise.frame".into(), hex(&frame(b"abc")));
    for (name, p1, p2) in scenarios() {
        let t = reference_transcript(&p1, &p2);
        g.insert(format!("hs.{name}.payload1"), hex(&p1));
        g.insert(format!("hs.{name}.payload2"), hex(&p2));
        g.insert(format!("hs.{name}.msg1"), hex(&t.msg1));
        g.insert(format!("hs.{name}.msg2"), hex(&t.msg2));
        g.insert(format!("hs.{name}.hash"), hex(&t.hash));
        g.insert(format!("hs.{name}.transport_i2r"), hex(&t.transport_i2r));
        g.insert(format!("hs.{name}.transport_r2i"), hex(&t.transport_r2i));
    }

    // v1 formats with fixed keys.
    let operator = SigningKey::from_bytes(&[0x01; 32]);
    let holder = SigningKey::from_bytes(&[0x02; 32]);
    let invitee = SigningKey::from_bytes(&[0x03; 32]);
    let operator_pk = operator.verifying_key().to_bytes();
    let holder_pk = holder.verifying_key().to_bytes();
    let invitee_pk = invitee.verifying_key().to_bytes();
    let channel = ChannelId([0x07; 32]);
    let noise_pk = x25519_public(&R_STATIC);

    let grant = ChannelGrant {
        channel,
        holder: holder_pk,
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 4_102_444_800,
    };
    let signed = SignedChannelGrant { signature: operator.sign(&grant.signing_bytes()).to_bytes(), grant };
    assert_eq!(verify_stateless(&operator_pk, &signed, 1), Ok(()));
    g.insert("grant.v1.signing_bytes".into(), hex(&signed.grant.signing_bytes()));
    g.insert("grant.v1.encode".into(), hex(&signed.encode()));
    g.insert("grant.v1.digest".into(), hex(&signed.digest()));
    for (label, direction, rights, delegable) in [
        ("accept_r_deleg", Direction::Accept, Rights::Read, true),
        ("both_w", Direction::Both, Rights::Write, false),
    ] {
        let grant = ChannelGrant { channel, holder: holder_pk, direction, rights, delegable, expires_at: 1_900_000_000 };
        let signed = SignedChannelGrant { signature: operator.sign(&grant.signing_bytes()).to_bytes(), grant };
        g.insert(format!("grant.v1.{label}.signing_bytes"), hex(&signed.grant.signing_bytes()));
        g.insert(format!("grant.v1.{label}.encode"), hex(&signed.encode()));
    }

    let invitation = ChannelInvitation {
        channel,
        invitee_identity: invitee_pk,
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 4_102_444_800,
    };
    let signed_inv =
        SignedChannelInvitation { signature: operator.sign(&invitation.signing_bytes()).to_bytes(), invitation };
    assert_eq!(verify_invitation(&operator_pk, &signed_inv, 1), Ok(()));
    g.insert("invite.v1.signing_bytes".into(), hex(&signed_inv.invitation.signing_bytes()));
    g.insert("invite.v1.encode".into(), hex(&signed_inv.encode()));
    g.insert("invite.v1.redeem_bytes".into(), hex(&invitation_redeem_bytes(&channel, &invitee_pk, &holder_pk)));
    g.insert(
        "invite.v1.redeem_challenge_bytes".into(),
        hex(&invitation_redeem_challenge_bytes(&channel, &invitee_pk, &holder_pk, &[0x09; 32])),
    );

    let attest = member_noise_attest_bytes(&channel, &holder_pk, &noise_pk);
    let attest_sig = holder.sign(&attest).to_bytes();
    assert!(verify_member_noise_attestation(&channel, &holder_pk, &noise_pk, &attest_sig));
    g.insert("attest.v1.bytes".into(), hex(&attest));
    g.insert("attest.v1.signature".into(), hex(&attest_sig));

    g.insert("revoke.v1.signing_bytes".into(), hex(&grant_revoke_signing_bytes(&channel, &signed.digest(), 4_102_444_800)));
    g.insert("link.v1.channel_id".into(), hex(&channel_id_for_link(&operator_pk, &holder_pk, &invitee_pk).0));

    // The classic formats next to the ones ct-wrap extends (grant v2 at the edge, recheck).
    for (label, endpoint) in [("direct", "198.51.100.7:4433"), ("relay_only", CHANNEL_ENDPOINT_RELAY_ONLY)] {
        let join = ChannelJoinRequest { grant: signed.clone(), endpoint: endpoint.to_string() };
        assert_eq!(ChannelJoinRequest::decode(&join.encode()), Ok(join.clone()));
        g.insert(format!("join.v1.{label}.encode"), hex(&join.encode()));
    }
    g.insert(
        "grant_status.v1.signing_bytes".into(),
        hex(&grant_status_signing_bytes(&channel, &invitee_pk, &signed.digest(), 1_800_000_000)),
    );
    g.insert("leave.v1.signing_bytes".into(), hex(&channel_leave_signing_bytes(&channel, &holder_pk, 1_800_000_000)));

    let staple_bytes = MembershipStaple::signing_bytes(&channel, &holder_pk, 1_800_000_000, 1_800_003_600);
    let staple = MembershipStaple {
        channel,
        holder: holder_pk,
        stapled_at: 1_800_000_000,
        expires_at: 1_800_003_600,
        signature: operator.sign(&staple_bytes).to_bytes(),
    };
    assert!(staple.is_valid(&operator_pk, 1_800_000_001));
    assert_eq!(MembershipStaple::decode(&staple.encode()), Ok(staple.clone()));
    g.insert("staple.v1.signing_bytes".into(), hex(&staple_bytes));
    g.insert("staple.v1.encode".into(), hex(&staple.encode()));

    // Every refusal frame of the closed vocabulary, and the vocabulary itself: a category that
    // is added or renamed shows up here.
    g.insert("refusal.categories".into(), hex(CHANNEL_REFUSAL_CATEGORIES.join(",").as_bytes()));
    for category in CHANNEL_REFUSAL_CATEGORIES {
        g.insert(format!("refusal.{category}"), hex(&encode_channel_refusal(category)));
    }
    g.insert(
        "phase.preamble".into(),
        hex(&[PHASE_PREAMBLE_MAGIC, PHASE_MARKER_RENDEZVOUS, PHASE_PREAMBLE_MAGIC, PHASE_MARKER_RELAY]),
    );
    g.insert(
        "pipeline_role.v1.channel_id".into(),
        hex(&channel_id_for_pipeline_role(&operator_pk, "pipeline-1", "worker").0),
    );
    g.insert(
        "topology_operator.v1.binding_bytes".into(),
        hex(&topology_operator_binding_bytes("topology-1", &operator_pk)),
    );

    for (k, v) in delivery_v2_records() {
        g.insert(k, v);
    }

    // The tunnel and mesh plane.
    let issuer = SigningKey::from_bytes(&[0x04; 32]);
    let credential = Credential {
        tenant: TenantId("tenant-1".into()),
        agent: AgentId("agent-1".into()),
        expires_at: 4_102_444_800,
    };
    let signed_cred =
        SignedCredential { signature: issuer.sign(&credential.signing_bytes()).to_bytes(), credential };
    assert_eq!(
        ct_common::credential::verify_stateless(&issuer.verifying_key().to_bytes(), &signed_cred, 1),
        Ok(())
    );
    assert_eq!(SignedCredential::decode(&signed_cred.encode()), Ok(signed_cred.clone()));
    g.insert("cred.v1.signing_bytes".into(), hex(&signed_cred.credential.signing_bytes()));
    g.insert("cred.v1.encode".into(), hex(&signed_cred.encode()));

    let capability = reference_capability();
    assert_eq!(Capability::decode(&capability.encode()), Ok(capability.clone()));
    g.insert("capability.v1.encode".into(), hex(&capability.encode()));
    g.insert("direct_token.v1.payload".into(), hex(&direct_handshake_payload(&capability.token)));

    for (k, v) in pump_v1_records() {
        g.insert(k, v);
    }
    for (k, v) in mux_v1_records() {
        g.insert(k, v);
    }
    g
}

/// The capability a `ct-client` imports out of band: routing token, the origin's static key
/// (the fixture responder's) and the edge address.
fn reference_capability() -> Capability {
    Capability {
        token: RoutingToken([0x5a; 32]),
        origin: OriginIdentity(x25519_public(&R_STATIC)),
        edge_addr: "198.51.100.7:4433".to_string(),
    }
}

/// Transport states of a reference `Noise_IK` handshake with the given fixed keys and empty
/// payloads: (initiator, responder).
fn reference_transports(
    i_static: &[u8; 32],
    r_static: &[u8; 32],
    i_ephemeral: &[u8; 32],
    r_ephemeral: &[u8; 32],
) -> (snow::TransportState, snow::TransportState) {
    let mut i = snow::Builder::new(NOISE_PARAMS.parse().unwrap())
        .local_private_key(i_static)
        .remote_public_key(&x25519_public(r_static))
        .fixed_ephemeral_key_for_testing_only(i_ephemeral)
        .build_initiator()
        .unwrap();
    let mut r = snow::Builder::new(NOISE_PARAMS.parse().unwrap())
        .local_private_key(r_static)
        .fixed_ephemeral_key_for_testing_only(r_ephemeral)
        .build_responder()
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let mut tmp = vec![0u8; 4096];
    let n = i.write_message(&[], &mut buf).unwrap();
    r.read_message(&buf[..n], &mut tmp).unwrap();
    let n = r.write_message(&[], &mut buf).unwrap();
    i.read_message(&buf[..n], &mut tmp).unwrap();
    (i.into_transport_mode().unwrap(), r.into_transport_mode().unwrap())
}

/// The record the real v1 pump `noise_pump` writes for the bytes `abc` on the transport keys of
/// the reference transcript (nonce 0): the bytes themselves, no tag. This is the pump of the
/// `ct-client` tunnel and of the server-side channel dialer.
fn pump_v1_records() -> Vec<(String, String)> {
    let (it, mut rt) = reference_transports(&I_STATIC, &R_STATIC, &I_EPHEMERAL, &R_EPHEMERAL);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async move {
        let (cipher, mut peer) = tokio::io::duplex(1 << 16);
        let (plain, mut app) = tokio::io::duplex(1 << 16);
        let pump = noise_pump(it, cipher, plain);
        let reference = async {
            let mut out = Vec::new();
            let mut tmp = vec![0u8; 4096];
            let mut buf = vec![0u8; 4096];
            app.write_all(b"abc").await.unwrap();
            let data = read_frame(&mut peer).await.unwrap();
            let m = rt.read_message(&data, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], b"abc", "v1 pump record: the bytes, no tag");
            out.push(("pump.v1.data".to_string(), hex(&frame(&data))));

            // Inbound: a record written by hand reaches the application unchanged.
            let n = rt.write_message(b"hello", &mut buf).unwrap();
            peer.write_all(&frame(&buf[..n])).await.unwrap();
            let mut got = [0u8; 5];
            app.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello");

            app.shutdown().await.unwrap();
            peer.shutdown().await.unwrap();
            out
        };
        let (result, out) = tokio::join!(pump, reference);
        result.expect("the v1 pump ends cleanly when both sides close");
        out
    })
}

const DIRECT_I_STATIC: [u8; 32] = [0x55; 32];
const DIRECT_R_STATIC: [u8; 32] = [0x66; 32];
const DIRECT_I_EPHEMERAL: [u8; 32] = [0x77; 32];
const DIRECT_R_EPHEMERAL: [u8; 32] = [0x88; 32];

/// The records the real `noise_pump_multiplexed` writes: DATA and CONTROL on the relay session
/// (nonces 0 and 1), the CUTOVER marker on the relay session (nonce 2), then DATA and CONTROL
/// on the direct session (nonces 0 and 1 of a second reference handshake with other fixed
/// keys). Each step is read back before the next one is triggered, so the order and with it the
/// nonces are fixed. In between, the pump is fed a CONTROL, a DATA and a CUTOVER record written
/// by hand and must route them as the tags say.
fn mux_v1_records() -> Vec<(String, String)> {
    let (it, mut rt) = reference_transports(&I_STATIC, &R_STATIC, &I_EPHEMERAL, &R_EPHEMERAL);
    let (dit, mut drt) =
        reference_transports(&DIRECT_I_STATIC, &DIRECT_R_STATIC, &DIRECT_I_EPHEMERAL, &DIRECT_R_EPHEMERAL);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async move {
        let (relay, mut relay_peer) = tokio::io::duplex(1 << 16);
        let (relay_read, relay_write) = tokio::io::split(relay);
        let (direct, mut direct_peer) = tokio::io::duplex(1 << 16);
        let (direct_read, direct_write) = tokio::io::split(direct);
        let (plain, mut app) = tokio::io::duplex(1 << 16);
        let (plain_read, plain_write) = tokio::io::split(plain);
        let (ctl_tx, ctl_rx) = tokio::sync::mpsc::unbounded_channel::<PumpControl>();
        let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(CONTROL_IN_CHANNEL_BOUND);
        let (dir_tx, dir_rx) = tokio::sync::oneshot::channel();
        let pump =
            noise_pump_multiplexed(it, relay_read, relay_write, plain_read, plain_write, ctl_rx, in_tx, dir_rx);

        let reference = async {
            let mut out = Vec::new();
            let mut tmp = vec![0u8; 4096];
            let mut buf = vec![0u8; 4096];

            // Outbound on the relay session.
            app.write_all(b"abc").await.unwrap();
            let data = read_frame(&mut relay_peer).await.unwrap();
            let m = rt.read_message(&data, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], b"\x00abc", "multiplexed DATA record: tag 0x00, then the bytes");
            out.push(("mux.v1.data".to_string(), hex(&frame(&data))));

            assert!(ctl_tx.send(PumpControl::Send(b"ctl".to_vec())).is_ok());
            let control = read_frame(&mut relay_peer).await.unwrap();
            let m = rt.read_message(&control, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], b"\x02ctl", "multiplexed CONTROL record: tag 0x02, then the message");
            out.push(("mux.v1.control".to_string(), hex(&frame(&control))));

            // Inbound on the relay session: CONTROL goes to the driver, DATA to the application.
            let n = rt.write_message(b"\x02ok", &mut buf).unwrap();
            relay_peer.write_all(&frame(&buf[..n])).await.unwrap();
            assert_eq!(in_rx.recv().await.unwrap(), b"ok");
            let n = rt.write_message(b"\x00hi", &mut buf).unwrap();
            relay_peer.write_all(&frame(&buf[..n])).await.unwrap();
            let mut got = [0u8; 2];
            app.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hi");

            // The direct session arrives, the driver asks for the cutover.
            assert!(dir_tx.send((dit, direct_read, direct_write)).is_ok());
            assert!(ctl_tx.send(PumpControl::Cutover).is_ok());
            let cutover = read_frame(&mut relay_peer).await.unwrap();
            let m = rt.read_message(&cutover, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], b"\x01", "CUTOVER record: tag 0x01 alone, on the relay session");
            out.push(("mux.v1.cutover".to_string(), hex(&frame(&cutover))));

            // Outbound after the cutover: on the direct session.
            app.write_all(b"xyz").await.unwrap();
            let data = read_frame(&mut direct_peer).await.unwrap();
            let m = drt.read_message(&data, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], b"\x00xyz");
            out.push(("mux.v1.direct_data".to_string(), hex(&frame(&data))));

            assert!(ctl_tx.send(PumpControl::Send(b"ctl".to_vec())).is_ok());
            let control = read_frame(&mut direct_peer).await.unwrap();
            let m = drt.read_message(&control, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], b"\x02ctl");
            out.push(("mux.v1.direct_control".to_string(), hex(&frame(&control))));

            // Inbound cutover: the marker on the relay session, the next record on the direct one.
            let n = rt.write_message(b"\x01", &mut buf).unwrap();
            relay_peer.write_all(&frame(&buf[..n])).await.unwrap();
            let n = drt.write_message(b"\x00yo", &mut buf).unwrap();
            direct_peer.write_all(&frame(&buf[..n])).await.unwrap();
            app.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"yo");

            app.shutdown().await.unwrap();
            direct_peer.shutdown().await.unwrap();
            relay_peer.shutdown().await.unwrap();
            out
        };
        let (result, out) = tokio::join!(pump, reference);
        result.expect("the multiplexed pump ends cleanly when all sides close");
        out
    })
}

/// The frames the real `noise_pump_v2` writes on the transport keys of the reference `caps`
/// transcript: DATA (`abc`), FIN (3 bytes sent, normal end) and the FIN_ACK (5 bytes received)
/// that answers the peer's FIN. The peer is driven by hand with the reference responder's transport state.
fn delivery_v2_records() -> Vec<(String, String)> {
    let offer = SessionCaps::DELIVERY_ACK.to_payload();
    let mut i = reference_initiator();
    let mut r = reference_responder();
    let mut buf = vec![0u8; 4096];
    let mut tmp = vec![0u8; 4096];
    let n = i.write_message(&offer, &mut buf).unwrap();
    r.read_message(&buf[..n], &mut tmp).unwrap();
    let n = r.write_message(&offer, &mut buf).unwrap();
    i.read_message(&buf[..n], &mut tmp).unwrap();
    let it = i.into_transport_mode().unwrap();
    let mut rt = r.into_transport_mode().unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async move {
        let (cipher, mut peer) = tokio::io::duplex(1 << 16);
        let (plain, mut app) = tokio::io::duplex(1 << 16);
        let pump = noise_pump_v2(it, cipher, plain, std::time::Duration::from_secs(30), |e: Option<&std::io::Error>| {
            if e.is_none() {
                FinReason::Normal
            } else {
                FinReason::LocalError
            }
        });
        let reference = async {
            let mut out = Vec::new();
            let mut tmp = vec![0u8; 4096];
            let mut buf = vec![0u8; 4096];
            // The member's local input: three bytes, then its end.
            app.write_all(b"abc").await.unwrap();
            app.shutdown().await.unwrap();

            let data = read_frame(&mut peer).await.unwrap();
            let m = rt.read_message(&data, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], b"\x00abc", "DATA record: tag 0x00, then the bytes");
            out.push(("delivery.v2.data".to_string(), hex(&frame(&data))));

            let fin = read_frame(&mut peer).await.unwrap();
            let m = rt.read_message(&fin, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], &[0x01, 0, 0, 0, 0, 0, 0, 0, 3, 0], "FIN record: tag, sent u64 BE, reason");
            out.push(("delivery.v2.fin".to_string(), hex(&frame(&fin))));

            // The peer acknowledges the three bytes, sends five of its own and ends its direction.
            for record in [&[0x02, 0, 0, 0, 0, 0, 0, 0, 3][..], b"\x00hello", &[0x01, 0, 0, 0, 0, 0, 0, 0, 5, 0]] {
                let n = rt.write_message(record, &mut buf).unwrap();
                peer.write_all(&frame(&buf[..n])).await.unwrap();
            }

            let fin_ack = read_frame(&mut peer).await.unwrap();
            let m = rt.read_message(&fin_ack, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], &[0x02, 0, 0, 0, 0, 0, 0, 0, 5], "FIN_ACK record: tag, received u64 BE");
            out.push(("delivery.v2.fin_ack".to_string(), hex(&frame(&fin_ack))));
            out
        };
        let (report, out) = tokio::join!(pump, reference);
        let report = report.expect("the v2 pump confirms delivery against the reference peer");
        assert_eq!((report.sent, report.received), (3, 5));
        out
    })
}

/// How many values the fixture holds at least: 38 handshake and v1 values, 2 join requests,
/// grant-status and leave preimages, 2 staple values, the refusal vocabulary and its 9
/// frames, the phase preamble, the pipeline-role id, the topology binding, 3 delivery v2
/// frames, 2 credential values, the capability, the direct-token payload, the v1 pump record
/// and 5 multiplexed-pump records. A fixture that lost entries fails even if what is left
/// still matches.
const PINNED_VALUES: usize = 70;

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/classic_wire_v1.txt")
}

fn render(g: &BTreeMap<String, String>) -> String {
    let mut out = String::from(
        "# Golden values of the classic wire. Written by tests/golden_classic_wire.rs with\n\
         # CT_GOLDEN_BLESS=1 on an untouched checkout of main. Do not edit by hand: a change here\n\
         # means existing channels no longer speak the bytes they spoke before.\n",
    );
    for (k, v) in g {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

fn load_fixture() -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(fixture_path()).expect("tests/fixtures/classic_wire_v1.txt is committed");
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once('=').expect("key=hex");
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn fixture_bytes(fx: &BTreeMap<String, String>, key: &str) -> Vec<u8> {
    ct_common::hex::decode(fx.get(key).unwrap_or_else(|| panic!("fixture has no {key}"))).unwrap()
}

#[test]
fn classic_wire_matches_the_fixture_recorded_on_main() {
    let computed = compute_golden();
    if std::env::var_os("CT_GOLDEN_BLESS").is_some() {
        std::fs::create_dir_all(fixture_path().parent().unwrap()).unwrap();
        std::fs::write(fixture_path(), render(&computed)).unwrap();
        eprintln!("blessed {} values into {}", computed.len(), fixture_path().display());
        return;
    }
    let fixture = load_fixture();
    for (k, v) in &fixture {
        assert_eq!(computed.get(k), Some(v), "golden value `{k}` differs from the fixture recorded on main");
    }
    for k in computed.keys() {
        assert!(fixture.contains_key(k), "value `{k}` is computed but not pinned; bless on main, not here");
    }
    assert!(
        fixture.len() >= PINNED_VALUES,
        "the fixture holds {} values, expected at least {PINNED_VALUES}",
        fixture.len()
    );
}

/// The sizes the classic handshake has always had. Independent of the fixture, so a re-blessed
/// fixture cannot hide a framing change.
#[test]
fn classic_message_sizes_are_the_noise_ik_sizes() {
    let fx = load_fixture();
    assert_eq!(fixture_bytes(&fx, "hs.empty.msg1").len(), 96);
    assert_eq!(fixture_bytes(&fx, "hs.empty.msg2").len(), 48);
    assert_eq!(fixture_bytes(&fx, "hs.caps.msg1").len(), 96 + 6);
    assert_eq!(fixture_bytes(&fx, "hs.caps.msg2").len(), 48 + 6);
    assert_eq!(fixture_bytes(&fx, "hs.direct_token.msg1").len(), 96 + 33);
    assert_eq!(String::from_utf8(fixture_bytes(&fx, "noise.params")).unwrap(), "Noise_IK_25519_ChaChaPoly_BLAKE2s");
    assert_eq!(fixture_bytes(&fx, "grant.v1.encode").len(), SignedChannelGrant::WIRE_LEN);
    assert_eq!(fixture_bytes(&fx, "invite.v1.encode").len(), SignedChannelInvitation::WIRE_LEN);
    // The join request is the grant followed by the endpoint, with nothing between them.
    assert_eq!(
        fixture_bytes(&fx, "join.v1.direct.encode"),
        [fixture_bytes(&fx, "grant.v1.encode"), b"198.51.100.7:4433".to_vec()].concat()
    );
    assert_eq!(fixture_bytes(&fx, "staple.v1.encode").len(), MembershipStaple::WIRE_LEN);
    // Delivery v2 frames: 2 length + 1 tag + body + 16 AEAD tag.
    assert_eq!(fixture_bytes(&fx, "delivery.v2.data").len(), 2 + 1 + 3 + 16);
    assert_eq!(fixture_bytes(&fx, "delivery.v2.fin").len(), 28);
    assert_eq!(fixture_bytes(&fx, "delivery.v2.fin_ack").len(), 27);
    assert_eq!(fixture_bytes(&fx, "phase.preamble"), [0xFF, 0x01, 0xFF, 0x02]);
    // Credential: signature(64) ‖ len(4) ‖ "tenant-1" ‖ len(4) ‖ "agent-1" ‖ expires_at(8).
    assert_eq!(fixture_bytes(&fx, "cred.v1.encode").len(), 64 + 4 + 8 + 4 + 7 + 8);
    // Its preimage starts with the length-prefixed domain `ct-cred:v1`.
    assert_eq!(&fixture_bytes(&fx, "cred.v1.signing_bytes")[..14], b"\x0a\x00\x00\x00ct-cred:v1");
    // Capability: token(32) ‖ origin(32) ‖ len(4) ‖ address.
    assert_eq!(fixture_bytes(&fx, "capability.v1.encode").len(), 32 + 32 + 4 + "198.51.100.7:4433".len());
    let token_payload = fixture_bytes(&fx, "direct_token.v1.payload");
    assert_eq!(token_payload.len(), DIRECT_HS_PAYLOAD_TOKEN_V1_LEN);
    assert_eq!(token_payload[0], DIRECT_HS_PAYLOAD_TOKEN_V1);
    assert_eq!(token_payload, fixture_bytes(&fx, "hs.direct_token.payload1"));
    // v1 pump: 2 length + body + 16 AEAD tag, no record tag. Multiplexed: one tag byte more.
    assert_eq!(fixture_bytes(&fx, "pump.v1.data").len(), 2 + 3 + 16);
    assert_eq!(fixture_bytes(&fx, "mux.v1.data").len(), 2 + 1 + 3 + 16);
    assert_eq!(fixture_bytes(&fx, "mux.v1.control").len(), 2 + 1 + 3 + 16);
    assert_eq!(fixture_bytes(&fx, "mux.v1.cutover").len(), 2 + 1 + 16);
    assert_eq!(fixture_bytes(&fx, "mux.v1.direct_data").len(), 2 + 1 + 3 + 16);
    assert_eq!(fixture_bytes(&fx, "mux.v1.direct_control").len(), 2 + 1 + 3 + 16);
    // Same key and nonce, another plaintext (the tag byte): the two pumps never write the
    // same record for the same bytes.
    assert_ne!(fixture_bytes(&fx, "pump.v1.data"), fixture_bytes(&fx, "mux.v1.data"));
}

/// Which real responder entry point a case drives.
#[derive(Clone, Copy, Debug)]
enum Resp {
    Plain,
    WithPeerKey,
    Verified,
    VerifiedWithCaps,
}

/// Feed the fixture's message 1 to a real responder and check its answer with the reference
/// initiator. Returns nothing; panics on any deviation.
async fn real_responder_accepts_fixture(which: Resp, scenario: &str) {
    let fx = load_fixture();
    let msg1 = fixture_bytes(&fx, &format!("hs.{scenario}.msg1"));
    let payload1 = fixture_bytes(&fx, &format!("hs.{scenario}.payload1"));
    let expected_msg2_len = fixture_bytes(&fx, &format!("hs.{scenario}.msg2")).len();
    let i_pub = x25519_public(&I_STATIC);

    let (mut peer, responder_side) = tokio::io::duplex(1 << 16);
    let (mut r_recv, mut r_send) = tokio::io::split(responder_side);
    // Exactly the classic bytes: one frame carrying message 1, nothing in front of it.
    peer.write_all(&frame(&msg1)).await.unwrap();

    let (mut session, expected_answer) = match which {
        Resp::Plain => (a2a_respond(&mut r_send, &mut r_recv, &R_STATIC).await.unwrap(), Vec::new()),
        Resp::WithPeerKey => {
            let (t, peer_key) = a2a_respond_with_peer_key(&mut r_send, &mut r_recv, &R_STATIC).await.unwrap();
            assert_eq!(peer_key, i_pub, "the responder learns the fixture initiator's static key");
            (t, Vec::new())
        }
        Resp::Verified => {
            (a2a_respond_verified(&mut r_send, &mut r_recv, &R_STATIC, &i_pub).await.unwrap(), Vec::new())
        }
        Resp::VerifiedWithCaps => {
            let (t, agreed) =
                a2a_respond_verified_with_caps(&mut r_send, &mut r_recv, &R_STATIC, &i_pub, SessionCaps::DELIVERY_ACK)
                    .await
                    .unwrap();
            let offered = SessionCaps::from_payload(&payload1).unwrap_or(SessionCaps::NONE);
            assert_eq!(agreed, offered.intersect(SessionCaps::DELIVERY_ACK));
            (t, agreed.to_payload())
        }
    };

    // The real responder wrote exactly one frame.
    let mut len = [0u8; 2];
    peer.read_exact(&mut len).await.unwrap();
    let n = u16::from_be_bytes(len) as usize;
    assert_eq!(n, 48 + expected_answer.len(), "{which:?}/{scenario}: message 2 has the classic length");
    if expected_answer == fixture_bytes(&fx, &format!("hs.{scenario}.payload2")) {
        assert_eq!(n, expected_msg2_len);
    }
    let mut msg2 = vec![0u8; n];
    peer.read_exact(&mut msg2).await.unwrap();

    // The reference initiator, rebuilt with the fixture's fixed keys, reproduces message 1 and
    // decrypts the real message 2 on the pre-change transcript.
    let mut i = reference_initiator();
    let mut buf = vec![0u8; 4096];
    let n1 = i.write_message(&payload1, &mut buf).unwrap();
    assert_eq!(&buf[..n1], &msg1[..]);
    let mut tmp = vec![0u8; 4096];
    let m = i.read_message(&msg2, &mut tmp).unwrap();
    assert_eq!(&tmp[..m], &expected_answer[..], "{which:?}/{scenario}: message 2 payload");
    let mut it = i.into_transport_mode().unwrap();

    // Transport records flow both ways with the classic framing.
    a2a_send(&mut r_send, &mut session, b"from the real responder").await.unwrap();
    let rec = read_frame(&mut peer).await.unwrap();
    let m = it.read_message(&rec, &mut tmp).unwrap();
    assert_eq!(&tmp[..m], b"from the real responder");
    let n = it.write_message(b"from the reference initiator", &mut buf).unwrap();
    peer.write_all(&frame(&buf[..n])).await.unwrap();
    assert_eq!(a2a_recv(&mut r_recv, &mut session).await.unwrap(), b"from the reference initiator");
}

#[tokio::test]
async fn real_responders_accept_the_fixture_message_1_and_answer_on_the_classic_transcript() {
    for scenario in ["empty", "caps", "direct_token"] {
        for which in [Resp::Plain, Resp::WithPeerKey, Resp::Verified, Resp::VerifiedWithCaps] {
            real_responder_accepts_fixture(which, scenario).await;
        }
    }
}

/// The real initiator against the reference responder (fixed keys, pre-change transcript).
async fn real_initiator_matches_classic(offer: Option<SessionCaps>) {
    let r_pub = x25519_public(&R_STATIC);
    let i_pub = x25519_public(&I_STATIC);
    let (peer, initiator_side) = tokio::io::duplex(1 << 16);
    let (mut i_recv, mut i_send) = tokio::io::split(initiator_side);
    let (mut p_recv, mut p_send) = tokio::io::split(peer);
    let payload1 = offer.map(|o| o.to_payload()).unwrap_or_default();
    let answer = payload1.clone();

    let reference = async {
        // The very first bytes on the wire are the 2-byte length of message 1: no preamble.
        let mut len = [0u8; 2];
        p_recv.read_exact(&mut len).await.unwrap();
        let n = u16::from_be_bytes(len) as usize;
        assert_eq!(n, 96 + payload1.len(), "message 1 has the classic length, nothing precedes it");
        let mut msg1 = vec![0u8; n];
        p_recv.read_exact(&mut msg1).await.unwrap();
        let mut r = reference_responder();
        let mut tmp = vec![0u8; 4096];
        let m = r.read_message(&msg1, &mut tmp).unwrap();
        assert_eq!(&tmp[..m], &payload1[..]);
        assert_eq!(r.get_remote_static().unwrap(), &i_pub[..]);
        let mut buf = vec![0u8; 4096];
        let n = r.write_message(&answer, &mut buf).unwrap();
        p_send.write_all(&frame(&buf[..n])).await.unwrap();
        let mut rt = r.into_transport_mode().unwrap();
        let rec = read_frame(&mut p_recv).await.unwrap();
        let m = rt.read_message(&rec, &mut tmp).unwrap();
        assert_eq!(&tmp[..m], b"from the real initiator");
    };
    let real = async {
        let mut session = match offer {
            None => a2a_initiate(&mut i_send, &mut i_recv, &I_STATIC, &r_pub).await.unwrap(),
            Some(o) => {
                let (t, agreed) = a2a_initiate_with_caps(&mut i_send, &mut i_recv, &I_STATIC, &r_pub, o).await.unwrap();
                assert_eq!(agreed, o);
                t
            }
        };
        a2a_send(&mut i_send, &mut session, b"from the real initiator").await.unwrap();
    };
    tokio::join!(reference, real);
}

#[tokio::test]
async fn real_initiators_write_exactly_the_classic_message_1() {
    real_initiator_matches_classic(None).await;
    real_initiator_matches_classic(Some(SessionCaps::NONE)).await;
    real_initiator_matches_classic(Some(SessionCaps::DELIVERY_ACK)).await;
}

/// The mesh-plane builders (`client_handshake`, `origin_handshake`, `origin_handshake_any`).
#[test]
fn mesh_builders_stay_on_the_classic_transcript() {
    let fx = load_fixture();
    let r_pub = x25519_public(&R_STATIC);
    let mut tmp = vec![0u8; 4096];
    let mut buf = vec![0u8; 4096];
    for scenario in ["empty", "caps", "direct_token"] {
        let msg1 = fixture_bytes(&fx, &format!("hs.{scenario}.msg1"));
        let payload1 = fixture_bytes(&fx, &format!("hs.{scenario}.payload1"));

        // origin_handshake reads the fixture's message 1.
        let mut origin = origin_handshake(&R_STATIC).unwrap();
        let m = origin.read_message(&msg1, &mut tmp).unwrap();
        assert_eq!(&tmp[..m], &payload1[..]);
        let n = origin.write_message(&[], &mut buf).unwrap();
        assert_eq!(n, 48);
        let mut i = reference_initiator();
        let mut scratch = vec![0u8; 4096];
        i.write_message(&payload1, &mut scratch).unwrap();
        assert_eq!(i.read_message(&buf[..n], &mut tmp).unwrap(), 0);

        // origin_handshake_any picks the right key among candidates.
        let any = origin_handshake_any(&[[0x77; 32], R_STATIC], &msg1);
        assert!(any.is_some(), "origin_handshake_any accepts the fixture's message 1");
        assert!(origin_handshake_any(&[[0x77; 32]], &msg1).is_none());

        // client_handshake produces a message 1 the reference responder reads.
        let mut client = client_handshake(&I_STATIC, &r_pub).unwrap();
        let n = client.write_message(&payload1, &mut buf).unwrap();
        assert_eq!(n, msg1.len());
        let mut r = reference_responder();
        let m = r.read_message(&buf[..n], &mut tmp).unwrap();
        assert_eq!(&tmp[..m], &payload1[..]);

        // client_handshake_for pins the origin key carried by the capability and nothing else:
        // the same message 1, readable by the reference responder, with the client's static key.
        let mut client = client_handshake_for(&I_STATIC, &reference_capability()).unwrap();
        let n = client.write_message(&payload1, &mut buf).unwrap();
        assert_eq!(n, msg1.len());
        let mut r = reference_responder();
        let m = r.read_message(&buf[..n], &mut tmp).unwrap();
        assert_eq!(&tmp[..m], &payload1[..]);
        assert_eq!(r.get_remote_static().unwrap(), &x25519_public(&I_STATIC)[..]);
        // A capability for another origin does not reach this responder.
        let mut other = reference_capability();
        other.origin = OriginIdentity(x25519_public(&[0x77; 32]));
        let mut client = client_handshake_for(&I_STATIC, &other).unwrap();
        let n = client.write_message(&payload1, &mut buf).unwrap();
        assert!(reference_responder().read_message(&buf[..n], &mut tmp).is_err());
    }
}
