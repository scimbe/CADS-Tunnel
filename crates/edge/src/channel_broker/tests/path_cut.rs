//! #1253 against a real kernel: two members on the real `:443` front door or the real WebSocket
//! listener, one of them cut off by a packet filter, so no FIN and no RST ever tells the edge.
//! Needs `iptables` and NET_ADMIN in a network namespace of its own, hence ignored. In a
//! container:
//!
//!   docker run --rm --cap-add NET_ADMIN -v <target>/debug/deps:/t:ro <image with iptables> \
//!     /t/ct_edge-<hash> --ignored --nocapture --test-threads=1 path_cut
use super::*;
use crate::serve::{serve_front_door, ChannelFrontDoor, ChannelMemberResolver};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CHANNEL: [u8; 32] = [0x53; 32];
type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

struct Members;

impl ChannelMemberResolver for Members {
    fn resolve_member<'a>(
        &'a self,
        channel: ChannelId,
        _holder: [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Option<([u8; 32], Option<[u8; 32]>, Option<[u8; 64]>)>> + Send + 'a>,
    > {
        Box::pin(async move { (channel.0 == CHANNEL).then_some((operator_pubkey(), None, None)) })
    }
}

fn iptables(args: &[&str]) {
    let out = std::process::Command::new("iptables").args(args).output().expect("iptables is installed");
    assert!(out.status.success(), "iptables {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Drops every packet between the edge and the client on `port`, both ways, until dropped.
struct Cut(u16);

impl Cut {
    fn new(port: u16) -> Self {
        for flag in ["--sport", "--dport"] {
            iptables(&["-I", "INPUT", "-p", "tcp", flag, &port.to_string(), "-j", "DROP"]);
        }
        Self(port)
    }
}

impl Drop for Cut {
    fn drop(&mut self) {
        for flag in ["--sport", "--dport"] {
            iptables(&["-D", "INPUT", "-p", "tcp", flag, &self.0.to_string(), "-j", "DROP"]);
        }
    }
}

/// One member's admission over `stream`, up to and including its ack.
async fn join<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, seed: u8, dir: Direction) -> S {
    let holder = holder_sk(seed);
    let req = ChannelJoinRequest {
        grant: grant_h(CHANNEL, &holder, dir, 4_000_000_000),
        endpoint: "relay-only".to_string(),
    };
    let bytes = req.encode();
    stream.write_all(&(bytes.len() as u16).to_be_bytes()).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    let mut challenge = [0u8; 32];
    stream.read_exact(&mut challenge).await.unwrap();
    stream.write_all(&holder.sign(&challenge).to_bytes()).await.unwrap();
    let ack = read_relay_ack_line(&mut stream).await;
    assert!(ack.starts_with(b"OK"), "{:?}", String::from_utf8_lossy(&ack));
    stream
}

/// Two members paired through the front door, each past its ack, one byte crossed each way.
async fn front_door_pair() -> (Tls, Tls) {
    crate::transport::install_crypto_provider();
    let ca = crate::pki::Ca::new("ct-edge-ca").unwrap();
    let sans = vec!["edge.test".to_string()];
    let channel_acceptor = crate::pki::build_channel_front_door_acceptor(&ca, sans.clone()).await.unwrap();
    let (leaf, key) = ca.issue(sans).unwrap();
    let shared = ct_common::tls_provider::server_builder().with_no_client_auth().with_single_cert(vec![leaf], key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(shared));
    let ctx = ChannelFrontDoor::standalone(Arc::new(Members), channel_acceptor);
    let state = Arc::new(crate::state::EdgeState::<quinn::Connection>::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(crate::transport::serve_listener(
        listener,
        None,
        "path-cut",
        None,
        crate::shutdown::ShutdownSignal::never(),
        None,
        move |tcp, _addr, permit| {
            let (ctx, acceptor, state) = (ctx.clone(), acceptor.clone(), state.clone());
            async move {
                let challenge = ct_common::pow::Challenge { nonce: [0u8; 16], difficulty: 0 };
                let _ = serve_front_door(
                    tcp, &state, &acceptor, &Default::default(), None, &challenge, Some(&ctx), None, None, None, None,
                    None, permit,
                )
                .await;
            }
        },
    ));

    let member = |seed: u8, dir: Direction| {
        let root = ca.root_der();
        async move {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(root).unwrap();
            let mut cfg = ct_common::tls_provider::client_builder().with_root_certificates(roots).with_no_client_auth();
            cfg.alpn_protocols = vec![b"ct-edge-channel-ka".to_vec()];
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let name = rustls::pki_types::ServerName::try_from("edge.test").unwrap();
            let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.expect("tls");
            join(tls, seed, dir).await
        }
    };
    let (mut a, mut b) = tokio::join!(member(1, Direction::Initiate), member(2, Direction::Accept));
    let mut got = [0u8; 1];
    a.write_all(b"x").await.unwrap();
    a.flush().await.unwrap();
    b.read_exact(&mut got).await.unwrap();
    b.write_all(b"y").await.unwrap();
    b.flush().await.unwrap();
    a.read_exact(&mut got).await.unwrap();
    (a, b)
}

/// Two members paired through the WebSocket listener, and B's local port.
async fn ws_pair() -> (tokio::io::DuplexStream, tokio::io::DuplexStream, u16) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    crate::transport::install_crypto_provider();
    let addr = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    tokio::spawn(crate::ws_channel::serve_ws_channel_with_pairer(
        addr,
        Arc::new(Members),
        new_shared_channel_pairer(),
        None,
        None,
        crate::shutdown::ShutdownSignal::never(),
        None,
        None,
    ));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let member = |seed: u8, dir: Direction| async move {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let (mut ws, _) = tokio_tungstenite::client_async("ws://edge.test/ws/channel", tcp).await.expect("upgrade");
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                tokio::select! {
                    m = ws.next() => match m {
                        Some(Ok(Message::Binary(b))) if far.write_all(&b).await.is_ok() => {}
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                        _ => return,
                    },
                    n = far.read(&mut buf) => match n {
                        Ok(n) if n > 0 && ws.send(Message::Binary(buf[..n].to_vec())).await.is_ok() => {}
                        _ => return,
                    },
                }
            }
        });
        (join(near, seed, dir).await, port)
    };
    let ((a, _), (b, port)) = tokio::join!(member(1, Direction::Initiate), member(2, Direction::Accept));
    (a, b, port)
}

/// Seconds until the edge ends `leg`: EOF or an error on its read side.
async fn gone_after(leg: &mut (impl tokio::io::AsyncRead + Unpin), since: Instant, limit: Duration) -> Duration {
    let mut sink = Vec::new();
    tokio::time::timeout(limit, leg.read_to_end(&mut sink)).await.expect("the leg outlived the test limit").ok();
    since.elapsed()
}

const LIMIT: Duration = Duration::from_secs(1_000);
const ORPHAN_BOUND: Duration = Duration::from_secs(30);

/// The partner's path is cut and this side then ends its session with a half-close, the way an
/// agent does once its own dead-peer detection fires.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs iptables and NET_ADMIN in its own network namespace"]
async fn path_cut_then_half_close_frees_the_leg_1253() {
    let (mut a, b) = front_door_pair().await;
    let _cut = Cut::new(b.get_ref().0.local_addr().unwrap().port());
    a.shutdown().await.unwrap();
    let took = gone_after(&mut a, Instant::now(), LIMIT).await;
    eprintln!("path-cut: half-closed leg gone after {took:?}");
    assert!(took <= ORPHAN_BOUND, "the leg of a cut-off partner stayed for {took:?}");
}

async fn gone_under_traffic(a: impl AsyncRead + AsyncWrite + Send + 'static, what: &str) {
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let started = Instant::now();
    let traffic = tokio::spawn(async move {
        while a_write.write_all(b"still here").await.is_ok() && a_write.flush().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    let took = gone_after(&mut a_read, started, LIMIT).await;
    traffic.abort();
    eprintln!("path-cut: {what} leg under traffic gone after {took:?}");
    assert!(took <= ORPHAN_BOUND, "the leg of a cut-off partner stayed for {took:?}");
}

/// The partner's path is cut and this side keeps sending.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs iptables and NET_ADMIN in its own network namespace"]
async fn path_cut_under_traffic_frees_the_leg_1253() {
    let (a, b) = front_door_pair().await;
    let _cut = Cut::new(b.get_ref().0.local_addr().unwrap().port());
    gone_under_traffic(a, ":443").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs iptables and NET_ADMIN in its own network namespace"]
async fn path_cut_under_traffic_frees_a_websocket_leg_1253() {
    let (a, _b, port) = ws_pair().await;
    let _cut = Cut::new(port);
    gone_under_traffic(a, "WebSocket").await;
}

/// An outage that ends in time costs nothing: every byte sent into it arrives afterwards.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs iptables and NET_ADMIN in its own network namespace"]
async fn path_cut_for_ten_seconds_keeps_the_session_1253() {
    let (mut a, mut b) = front_door_pair().await;
    let cut = Cut::new(b.get_ref().0.local_addr().unwrap().port());
    for i in 0..10u8 {
        a.write_all(&[i]).await.unwrap();
        a.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    drop(cut);
    let mut got = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(30), b.read_exact(&mut got)).await.expect("resumed").expect("not cut");
    assert_eq!(got, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    b.write_all(b"back").await.unwrap();
    let mut back = [0u8; 4];
    a.read_exact(&mut back).await.expect("both ways");
}

/// A member that stops reading for longer than every bound keeps its session and gets all of it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes 45 s; runs with the path_cut tests"]
async fn path_cut_is_not_seen_in_a_slow_reader_1253() {
    const LEN: usize = 32 * 1024 * 1024;
    let (mut a, mut b) = front_door_pair().await;
    let sender = tokio::spawn(async move {
        a.write_all(&vec![7u8; LEN]).await.expect("the slow reader's partner is not cut");
        a.shutdown().await.unwrap();
        a
    });
    tokio::time::sleep(Duration::from_secs(45)).await;
    assert!(!sender.is_finished(), "everything on the way really was full");
    let mut got = Vec::new();
    b.read_to_end(&mut got).await.expect("the slow reader is not cut");
    assert_eq!(got.len(), LEN);
    sender.await.unwrap();
}
