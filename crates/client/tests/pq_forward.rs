//! The forward tunnel under `ct-e2e/1` (profile `mesh-pq`), against an Origin in every mode.
//!
//! The Edge of these tests is the minimum the client talks to before the handshake: it reads
//! the `C` marker, sends a proof-of-work challenge, checks the answer for the token, and from
//! then on is a wire to the Origin. The Origin is built from the same `ct-common` functions an
//! agent uses (`read_first_frame`, `tunnel_respond`, the classic `origin_handshake`), so the
//! mixed operation of old and new clients against an Origin that is being switched over is
//! exercised with the real client code on one side.
//!
//! Every exchange runs under a deadline: a regression fails the test, it does not hang it.

use std::future::Future;
use std::time::Duration;

use ct_client::noise::client_noise_exchange;
use ct_client::pq::{self, ClientPq};
use ct_common::ctwrap::e2e::{GateKey, UnlimitedKemGate};
use ct_common::ctwrap::mesh::{
    self, read_first_frame, tunnel_refuse_classic, tunnel_respond, FirstFrame, MeshE2eMode, MeshPqPeer, MeshPqPeers,
    TunnelAdmission, TunnelClients,
};
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_common::noise::{frame, generate_static_keypair, noise_pump, origin_handshake, read_frame, StaticKeypair};
use ct_common::pow::{check_request, Challenge};
use ct_common::{Capability, OriginIdentity, RoutingToken};
use tokio::io::{join, AsyncReadExt, AsyncWriteExt, DuplexStream};

const DEADLINE: Duration = Duration::from_secs(60);
const SETUP: Duration = Duration::from_secs(20);

async fn within<F: Future>(what: &str, f: F) -> F::Output {
    tokio::time::timeout(DEADLINE, f).await.unwrap_or_else(|_| panic!("{what}: did not finish within {DEADLINE:?}"))
}

struct Origin {
    noise: StaticKeypair,
    mlkem: MlKemKeypair,
    token: RoutingToken,
}

impl Origin {
    fn new() -> Self {
        Self { noise: generate_static_keypair(), mlkem: mesh::generate_key(), token: RoutingToken([0x5a; 32]) }
    }
    fn capability(&self) -> Capability {
        Capability {
            token: self.token.clone(),
            origin: OriginIdentity(self.noise.public),
            edge_addr: "127.0.0.1:4433".to_string(),
        }
    }
    fn descriptor(&self) -> MeshPqPeer {
        MeshPqPeer::of(&self.noise.private, &self.mlkem)
    }
}

/// The Edge side of the rendezvous on `stream`: `C`, challenge, proof of work for `token`.
async fn edge_rendezvous(stream: &mut DuplexStream, token: &RoutingToken) {
    let mut marker = [0u8; 1];
    stream.read_exact(&mut marker).await.unwrap();
    assert_eq!(&marker, b"C", "the rendezvous opens with the classic client marker");
    let challenge = Challenge { nonce: [7; 16], difficulty: 8 };
    let mut wire = challenge.nonce.to_vec();
    wire.push(challenge.difficulty);
    stream.write_all(&wire).await.unwrap();
    let mut request = [0u8; 40];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(check_request(&challenge, &request).as_ref(), Ok(token), "classic proof of work for the token");
}

/// What the Origin did with one tunnel stream.
#[derive(Debug, PartialEq, Eq)]
enum Served {
    Classic,
    CtE2e1,
    Refused(String),
}

/// Edge plus Origin on the far end of `stream`: rendezvous, then the Origin in `mode`, then an
/// echo service behind the session.
async fn edge_and_origin(mut stream: DuplexStream, origin: &Origin, mode: MeshE2eMode, clients: TunnelClients<'_>) -> Served {
    edge_rendezvous(&mut stream, &origin.token).await;
    let (mut recv, mut send) = tokio::io::split(stream);

    // An Origin in mode `classic` does not look at the first frame at all: it is the code
    // from before this profile.
    let first = if mode.accepts_pq() {
        match read_first_frame(&mut recv).await {
            Ok(first) => first,
            Err(e) => return Served::Refused(e.to_string()),
        }
    } else {
        match read_frame(&mut recv).await {
            Ok(m1) => FirstFrame::Classic(m1),
            Err(e) => return Served::Refused(e.to_string()),
        }
    };
    let (transport, served) = match first {
        FirstFrame::Classic(m1) => {
            if !mode.accepts_classic() {
                let e = tunnel_refuse_classic(&mut send).await;
                let _ = send.shutdown().await;
                return Served::Refused(e.to_string());
            }
            let mut hs = origin_handshake(&origin.noise.private).unwrap();
            let mut buf = vec![0u8; 65535];
            if let Err(e) = hs.read_message(&m1, &mut buf) {
                let _ = send.shutdown().await;
                return Served::Refused(format!("classic message 1: {e}"));
            }
            let n = hs.write_message(&[], &mut buf).unwrap();
            send.write_all(&frame(&buf[..n])).await.unwrap();
            (hs.into_transport_mode().unwrap(), Served::Classic)
        }
        FirstFrame::PqPreamble => {
            let gate = UnlimitedKemGate;
            let admission = TunnelAdmission { gate: &gate, source: GateKey::source(b"edge"), read_timeout: SETUP };
            match tunnel_respond(
                &mut send,
                &mut recv,
                &[origin.noise.private],
                &origin.mlkem,
                clients,
                admission,
                |classic| classic.is_empty(),
            )
            .await
            {
                Ok(session) => (session.transport, Served::CtE2e1),
                Err(e) => {
                    let _ = send.shutdown().await;
                    return Served::Refused(e.to_string());
                }
            }
        }
    };

    // The service behind the Origin: an echo.
    let (service, mut far) = tokio::io::duplex(1 << 16);
    let echo = async move {
        let mut buf = vec![0u8; 16384];
        loop {
            match far.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if far.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = far.shutdown().await;
    };
    let pump = noise_pump(transport, join(recv, send), service);
    let _ = tokio::join!(pump, echo);
    served
}

/// Push `len` bytes through a forward tunnel opened with `pq` and compare the echo.
async fn forward_round_trip(origin: &Origin, mode: MeshE2eMode, clients: TunnelClients<'_>, pq: &ClientPq, len: usize) -> (Result<(), String>, Served) {
    let (client_stream, far_stream) = tokio::io::duplex(1 << 16);
    let (c_recv, c_send) = tokio::io::split(client_stream);
    let (app, mut app_test) = tokio::io::duplex(1 << 16);
    let tunnel = async {
        pq::tunnel_stream_on(c_send, c_recv, &origin.token, pq, app, SETUP).await.map_err(|e| e.to_string())
    };
    let user = async {
        let payload: Vec<u8> = (0..len as u32).map(|i| (i % 251) as u8).collect();
        let (mut r, mut w) = tokio::io::split(&mut app_test);
        let write = async {
            w.write_all(&payload).await?;
            w.shutdown().await
        };
        let read = async {
            let mut got = Vec::with_capacity(len);
            r.read_to_end(&mut got).await.map(|_| got)
        };
        let (written, got) = tokio::join!(write, read);
        match (written, got) {
            (Ok(()), Ok(got)) if got == payload => Ok(()),
            (Ok(()), Ok(got)) => Err(format!("echo differs: {} of {} bytes", got.len(), payload.len())),
            (w, g) => Err(format!("application stream: write {w:?}, read {:?}", g.map(|v| v.len()))),
        }
    };
    let far = edge_and_origin(far_stream, origin, mode, clients);
    let (tunnel, user, served) = within("forward round trip", async { tokio::join!(tunnel, user, far) }).await;
    (tunnel.and(user), served)
}

fn client_for(origin: &Origin) -> ClientPq {
    let cap = origin.capability();
    ClientPq::ephemeral(ClientPq::origin_for(&cap, &origin.descriptor().encode()).unwrap())
}

#[tokio::test]
async fn the_forward_tunnel_carries_a_megabyte_under_ct_e2e1_to_every_origin_that_accepts_it() {
    let origin = Origin::new();
    let pq = client_for(&origin);
    for mode in [MeshE2eMode::PqAccept, MeshE2eMode::PqPrefer, MeshE2eMode::PqRequired] {
        let (res, served) = forward_round_trip(&origin, mode, TunnelClients::Bearer, &pq, 1 << 20).await;
        assert_eq!(served, Served::CtE2e1, "{mode}");
        res.unwrap_or_else(|e| panic!("{mode}: {e}"));
    }
}

/// Two steps apart in the rollout: a client that requires `ct-e2e/1` against an Origin that is
/// still classic. The tunnel fails within the setup deadline; it does not fall back and it
/// does not hang.
#[tokio::test]
async fn a_classic_origin_gives_a_pq_client_an_error_and_never_a_classic_tunnel() {
    let origin = Origin::new();
    let pq = client_for(&origin);
    let started = std::time::Instant::now();
    let (res, served) = forward_round_trip(&origin, MeshE2eMode::Classic, TunnelClients::Bearer, &pq, 1024).await;
    assert!(matches!(served, Served::Refused(_)), "{served:?}");
    let err = res.unwrap_err();
    assert!(err.contains("does not speak ct-e2e/1"), "{err}");
    assert!(started.elapsed() < SETUP, "failed by the peer's close, not by waiting for the deadline");
}

/// The classic client of this crate, unchanged, against an Origin in every mode: served while
/// the Origin still accepts the classic suite, refused with the `pq_refused` frame after.
#[tokio::test]
async fn the_classic_client_is_served_until_the_origin_requires_pq() {
    let origin = Origin::new();
    let cap = origin.capability();
    for mode in MeshE2eMode::ALL {
        let (client_stream, far_stream) = tokio::io::duplex(1 << 16);
        let (mut c_recv, mut c_send) = tokio::io::split(client_stream);
        let client_kp = generate_static_keypair();
        let client = async {
            // What `client_tunnel_noise` does on its stream, with the real exchange function.
            c_send.write_all(b"C").await.unwrap();
            let mut chal = [0u8; 17];
            c_recv.read_exact(&mut chal).await.unwrap();
            let challenge = Challenge { nonce: chal[..16].try_into().unwrap(), difficulty: chal[16] };
            let req = ct_common::pow::build_request(&challenge, &cap.token).unwrap();
            c_send.write_all(&req).await.unwrap();
            let res = client_noise_exchange(&mut c_send, &mut c_recv, &client_kp.private, &cap, b"ping").await;
            let _ = c_send.shutdown().await;
            res.map_err(|e| e.to_string())
        };
        // The echo behind the Origin answers the one record `client_noise_exchange` sends.
        let far = edge_and_origin(far_stream, &origin, mode, TunnelClients::Bearer);
        let (res, served) = within("classic client", async { tokio::join!(client, far) }).await;
        if mode.accepts_classic() {
            assert_eq!(served, Served::Classic, "{mode}");
            assert_eq!(res.unwrap(), b"ping", "{mode}");
        } else {
            assert!(matches!(served, Served::Refused(ref why) if why.contains("pq_refused")), "{mode}: {served:?}");
            assert!(res.is_err(), "{mode}: the classic client gets no tunnel");
        }
    }
}

#[tokio::test]
async fn an_origin_that_pins_its_clients_admits_the_key_file_and_nothing_else() {
    let origin = Origin::new();
    let cap = origin.capability();
    let path = std::env::temp_dir().join(format!(
        "ct-client-pq-key-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let path_str = path.to_str().unwrap();
    let descriptor = pq::keygen(path_str).unwrap();
    assert_eq!(pq::identity(path_str).unwrap(), descriptor, "the key file is one stable identity");
    assert!(pq::keygen(path_str).is_err(), "an existing key file is never overwritten");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    let mut pinned = MeshPqPeers::new();
    pinned.insert(descriptor.clone()).unwrap();
    let origin_peer = ClientPq::origin_for(&cap, &origin.descriptor().encode()).unwrap();
    let key = mesh::TunnelClientKey::from_mlkem(mesh::read_key_file(&path).unwrap()).unwrap();
    let from_file = ClientPq { origin: origin_peer.clone(), key, persistent: true };
    assert_eq!(from_file.key.descriptor(), descriptor);
    std::fs::remove_file(&path).unwrap();

    let (res, served) =
        forward_round_trip(&origin, MeshE2eMode::PqRequired, TunnelClients::Pinned(&pinned), &from_file, 4096).await;
    assert_eq!(served, Served::CtE2e1);
    res.unwrap();

    let stranger = ClientPq::ephemeral(origin_peer);
    let (res, served) =
        forward_round_trip(&origin, MeshE2eMode::PqRequired, TunnelClients::Pinned(&pinned), &stranger, 4096).await;
    assert!(matches!(served, Served::Refused(ref why) if why.contains("not authorized")), "{served:?}");
    assert!(res.is_err());
}

#[test]
fn an_origin_descriptor_for_another_origin_is_refused_at_startup() {
    let origin = Origin::new();
    let other = Origin::new();
    let err = ClientPq::origin_for(&origin.capability(), &other.descriptor().encode()).unwrap_err();
    assert!(err.contains("different Origin"), "{err}");
    assert!(ClientPq::origin_for(&origin.capability(), "ct-mesh-pq-peer:v1:abc").is_err());
    // Surrounding whitespace of the file is not part of the descriptor.
    let padded = format!("  {}\n", origin.descriptor().encode());
    assert!(ClientPq::origin_for(&origin.capability(), &padded).is_ok());
}
