//! Golden values of the classic TUNNEL and MESH plane that the strand `ct-wrap/mesh` works
//! next to, in addition to `golden_classic_wire.rs`.
//!
//! Profile `mesh-pq` (`ct_common::ctwrap::mesh`) puts the hybrid suite `ct-e2e/1` into three
//! places: the relay session of two channel members, the direct session after an upgrade,
//! and the tunnel of a `ct-client`. Every one of them keeps its classic bytes when the
//! profile is not switched on. `golden_classic_wire.rs` pins the handshakes, the records of
//! the pumps and the formats of the join. This file pins what sits around those on the same
//! streams and was not pinned there:
//!
//! - the in-band upgrade messages (`Offer`, `Ready`, `Abort`) the relay-to-direct upgrade
//!   sends inside the multiplexed session, and the decoder's verdict on malformed ones;
//! - the rendezvous request a `ct-client` sends before its handshake (`solution ‖ token`),
//!   the layout the edge checks, for a fixed challenge;
//! - the whole opening of a classic client on a tunnel stream: the `C` marker, the request,
//!   the framed message 1 -- one byte string, so that a preamble, a reordering or a second
//!   frame in front of the handshake shows;
//! - the agent binding `ct-agent-binding:v1` (signing bytes and wire) and the registration
//!   challenge `ct-agent-reg:v1` an agent answers when it registers its tunnel;
//! - the frames of the `:443` fallback framing a channel session falls back to (`DATA`,
//!   `KEEPALIVE`, `KEEPALIVE_ACK`, `FIN`) and what the reader makes of them;
//! - the acknowledgement line of a channel join as the member parses it: the peer's Noise
//!   key, holder and attestation the channel session is then pinned to.
//!
//! The fixture `tests/fixtures/classic_mesh_v1.txt` was written by THIS file with
//! `CT_GOLDEN_BLESS=1` on an untouched checkout of `main` (10795f8); it uses nothing of
//! `ct_common::ctwrap`, so it compiles there as it is. Every asynchronous step runs under a
//! deadline: a deviation makes the test fail, it never makes it wait.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use ct_common::agent_binding::{registration_challenge_bytes, sign_registration, AgentBinding, SignedAgentBinding};
use ct_common::channel_wire::parse_channel_ack;
use ct_common::fallback_framing::{Frame, FrameReader, FrameWriter};
use ct_common::noise::{frame, NOISE_PARAMS};
use ct_common::pow::{assemble_request, build_request, check_request, verify, Challenge};
use ct_common::upgrade::UpgradeMsg;
use ct_common::RoutingToken;
use ed25519_dalek::SigningKey;

/// The number of values this file pins. A fixture with fewer was truncated.
const PINNED_VALUES: usize = 29;

const DEADLINE: Duration = Duration::from_secs(20);

// The same fixed keys as golden_classic_wire.rs.
const I_STATIC: [u8; 32] = [0x11; 32];
const R_STATIC: [u8; 32] = [0x22; 32];
const I_EPHEMERAL: [u8; 32] = [0x33; 32];

fn hex(b: &[u8]) -> String {
    ct_common::hex::encode(b)
}

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

fn reference_challenge() -> Challenge {
    Challenge { nonce: [0x11; 16], difficulty: 12 }
}

fn reference_token() -> RoutingToken {
    RoutingToken([0x5a; 32])
}

/// Message 1 of the classic client handshake with fixed keys and the empty payload.
fn reference_message1() -> Vec<u8> {
    let mut initiator = snow::Builder::new(NOISE_PARAMS.parse().unwrap())
        .local_private_key(&I_STATIC)
        .remote_public_key(&x25519_public(&R_STATIC))
        .fixed_ephemeral_key_for_testing_only(&I_EPHEMERAL)
        .build_initiator()
        .unwrap();
    let mut buf = vec![0u8; 65535];
    let n = initiator.write_message(&[], &mut buf).unwrap();
    buf.truncate(n);
    buf
}

async fn fallback_frames() -> Vec<(String, String)> {
    async fn written<F, Fut>(write: F) -> Vec<u8>
    where
        F: FnOnce(FrameWriter<Vec<u8>>) -> Fut,
        Fut: std::future::Future<Output = FrameWriter<Vec<u8>>>,
    {
        write(FrameWriter::new(Vec::new())).await.into_inner()
    }
    let data = written(|mut w| async move {
        w.data(b"abc").await.unwrap();
        w
    })
    .await;
    let empty = written(|mut w| async move {
        w.data(b"").await.unwrap();
        w
    })
    .await;
    let keepalive = written(|mut w| async move {
        w.keepalive(0x0102_0304_0506_0708).await.unwrap();
        w
    })
    .await;
    let ack = written(|mut w| async move {
        w.keepalive_ack(0x0102_0304_0506_0708).await.unwrap();
        w
    })
    .await;
    let fin = written(|mut w| async move {
        w.fin().await.unwrap();
        w
    })
    .await;

    // What the reader makes of the same bytes, in one stream.
    let mut stream = Vec::new();
    for part in [&data, &empty, &keepalive, &ack, &fin] {
        stream.extend_from_slice(part);
    }
    let mut reader = FrameReader::new(&stream[..]);
    let mut seen = Vec::new();
    while let Ok(Some(f)) = reader.next().await {
        let fin = f == Frame::Fin;
        seen.push(format!("{f:?}"));
        if fin {
            break;
        }
    }
    vec![
        ("fallback.v1.data".into(), hex(&data)),
        ("fallback.v1.data_empty".into(), hex(&empty)),
        ("fallback.v1.keepalive".into(), hex(&keepalive)),
        ("fallback.v1.keepalive_ack".into(), hex(&ack)),
        ("fallback.v1.fin".into(), hex(&fin)),
        ("fallback.v1.read_back".into(), hex(seen.join("|").as_bytes())),
    ]
}

async fn compute_golden() -> BTreeMap<String, String> {
    let mut g = BTreeMap::new();

    // The in-band upgrade messages.
    let offer = UpgradeMsg::Offer { direct_endpoint: "192.0.2.7:4433 r=198.51.100.9:61000".into() };
    g.insert("upgrade.v1.offer".into(), hex(&offer.encode()));
    g.insert("upgrade.v1.ready".into(), hex(&UpgradeMsg::Ready.encode()));
    g.insert("upgrade.v1.abort".into(), hex(&UpgradeMsg::Abort.encode()));
    let verdicts: Vec<String> = [
        &offer.encode()[..],
        &UpgradeMsg::Ready.encode()[..],
        &UpgradeMsg::Abort.encode()[..],
        &[][..],
        &[0][..],
        &[1, 0][..],
        &[2, 0][..],
        &[3][..],
        &[0, 0xff][..],
    ]
    .iter()
    .map(|bytes| format!("{:?}", UpgradeMsg::decode(bytes)))
    .collect();
    g.insert("upgrade.v1.decode".into(), hex(verdicts.join("|").as_bytes()));

    // The rendezvous request of a ct-client.
    let challenge = reference_challenge();
    let token = reference_token();
    let request = build_request(&challenge, &token).expect("difficulty 12 is solvable");
    g.insert("pow.v1.request".into(), hex(&request));
    g.insert("pow.v1.assemble".into(), hex(&assemble_request(0x0102_0304_0506_0708, &token)));
    let solution = u64::from_le_bytes(request[..8].try_into().unwrap());
    let checks = format!(
        "verify={} check={} wrong_token={} short={}",
        verify(&challenge, &token, solution),
        check_request(&challenge, &request).map(|t| t == token).unwrap_or(false),
        verify(&challenge, &RoutingToken([0x5b; 32]), solution),
        check_request(&challenge, &request[..39]).is_ok(),
    );
    g.insert("pow.v1.checks".into(), hex(checks.as_bytes()));

    // The whole opening of a classic client on a tunnel stream.
    let message1 = reference_message1();
    let mut opening = b"C".to_vec();
    opening.extend_from_slice(&request);
    opening.extend_from_slice(&frame(&message1));
    g.insert("tunnel.v1.client_opening".into(), hex(&opening));
    g.insert("tunnel.v1.client_opening.len".into(), hex(&(opening.len() as u32).to_be_bytes()));

    // Agent binding and registration.
    let issuer = SigningKey::from_bytes(&[0x07; 32]);
    let agent = SigningKey::from_bytes(&[0x09; 32]);
    let binding = AgentBinding {
        tunnel_id: "tunnel-golden".into(),
        token_hash: [0x5c; 32],
        agent_pubkey: agent.verifying_key().to_bytes(),
        issued_at: 1_700_000_000,
        expires_at: 1_700_086_400,
    };
    g.insert("agent_binding.v1.signing_bytes".into(), hex(&binding.signing_bytes()));
    g.insert("agent_binding.v1.fingerprint".into(), hex(&binding.key_fingerprint()));
    let signed = SignedAgentBinding::mint(&issuer, binding);
    g.insert("agent_binding.v1.encode".into(), hex(&signed.encode()));
    g.insert(
        "agent_binding.v1.decode_round_trip".into(),
        hex(format!("{}", SignedAgentBinding::decode(&signed.encode()).ok() == Some(signed.clone())).as_bytes()),
    );
    let nonce = [0x42; 32];
    g.insert("agent_reg.v1.challenge_bytes".into(), hex(&registration_challenge_bytes(&nonce, &token.0)));
    g.insert("agent_reg.v1.signature".into(), hex(&sign_registration(&agent, &nonce, &token.0)));

    // The :443 fallback framing.
    for (k, v) in fallback_frames().await {
        g.insert(k, v);
    }

    // The acknowledgement of a channel join as the member parses it.
    let noise = hex(&[0xa1; 32]);
    let holder = hex(&[0xb2; 32]);
    let attestation = hex(&[0xc3; 64]);
    let acks = [
        format!("OK 192.0.2.7:4433 {noise} {holder} {attestation} r=198.51.100.9:61000"),
        format!("OK 192.0.2.7:4433 {noise} {holder} {attestation}"),
        format!("OK 192.0.2.7:4433 {noise}"),
        "OK 192.0.2.7:4433".to_string(),
        "OK".to_string(),
        format!("OK relay {noise} {holder} {attestation} x=1 r=[2001:db8::1]:443"),
        "NO".to_string(),
        "garbage".to_string(),
    ];
    for (i, ack) in acks.iter().enumerate() {
        g.insert(format!("join_ack.v1.{i}"), hex(format!("{ack} => {:?}", parse_channel_ack(ack)).as_bytes()));
    }
    g
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/classic_mesh_v1.txt")
}

fn render(g: &BTreeMap<String, String>) -> String {
    let mut out = String::from(
        "# Golden values of the classic tunnel and mesh plane. Written by\n\
         # tests/golden_classic_mesh.rs with CT_GOLDEN_BLESS=1 on an untouched checkout of main.\n\
         # Do not edit by hand: a change here means existing tunnels and channels no longer speak\n\
         # the bytes they spoke before.\n",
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
    let text = std::fs::read_to_string(fixture_path()).expect("tests/fixtures/classic_mesh_v1.txt is committed");
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once('=').expect("key=hex");
            (k.to_string(), v.to_string())
        })
        .collect()
}

#[tokio::test]
async fn classic_tunnel_and_mesh_plane_matches_the_fixture_recorded_on_main() {
    let computed = tokio::time::timeout(DEADLINE, compute_golden()).await.expect("computing the values hung");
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

/// Independent of the fixture, so a re-blessed fixture cannot hide a change: the sizes and
/// the fixed bytes of the classic opening.
#[test]
fn the_classic_tunnel_opening_has_the_sizes_it_always_had() {
    let message1 = reference_message1();
    assert_eq!(message1.len(), 96, "Noise_IK message 1 with an empty payload: e(32) ‖ s(48) ‖ tag(16)");
    let request = build_request(&reference_challenge(), &reference_token()).unwrap();
    assert_eq!(request.len(), 40, "solution(8 LE) ‖ token(32)");
    assert_eq!(&request[8..], &reference_token().0);
    // The first frame of a classic handshake can never have the length of a ct-e2e/1
    // preamble (5 bytes): that difference is what the profile's negotiation rests on.
    assert_eq!(&frame(&message1)[..2], &[0x00, 0x60]);
    assert_eq!(UpgradeMsg::Ready.encode(), vec![1]);
    assert_eq!(UpgradeMsg::Abort.encode(), vec![2]);
}

/// A classic responder (the reference, no ct-wrap code) accepts the pinned opening's message
/// 1 and learns the initiator's static key: the opening is a working handshake, not just bytes.
#[test]
fn the_pinned_opening_is_a_working_classic_handshake() {
    let fixture = load_fixture();
    let opening = ct_common::hex::decode(fixture.get("tunnel.v1.client_opening").expect("pinned")).unwrap();
    assert_eq!(opening[0], b'C');
    let framed = &opening[1 + 40..];
    let len = u16::from_be_bytes([framed[0], framed[1]]) as usize;
    assert_eq!(framed.len(), 2 + len, "exactly one frame after the request");
    let mut responder = snow::Builder::new(NOISE_PARAMS.parse().unwrap())
        .local_private_key(&R_STATIC)
        .build_responder()
        .unwrap();
    let mut out = vec![0u8; 65535];
    let n = responder.read_message(&framed[2..], &mut out).expect("the classic responder reads message 1");
    assert_eq!(n, 0, "empty payload");
    assert_eq!(responder.get_remote_static(), Some(&x25519_public(&I_STATIC)[..]));
}
