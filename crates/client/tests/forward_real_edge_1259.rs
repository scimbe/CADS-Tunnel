//! #1259: forward mode against the REAL edge connection loop and the REAL ct-agent stream
//! server. `client_forward` keeps ONE QUIC connection to the edge and opens one stream per
//! local connection; the edge used to serve the first stream of a client connection and then
//! stop accepting, so every later local connection timed out.
//!
//! Hermetic: loopback only. The Origin is a TCP echo server behind the agent.

use std::sync::Arc;
use std::time::Duration;

use ct_client::transport::client_forward;
use ct_common::metrics::TunnelMetrics;
use ct_common::noise::generate_static_keypair;
use ct_common::pow::Challenge;
use ct_common::{Capability, OriginIdentity, RoutingToken};
use ct_edge::serve::serve_agent_connection;
use ct_edge::state::EdgeState;
use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
use quinn::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DEADLINE: Duration = Duration::from_secs(60);

struct Rig {
    local: std::net::SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

async fn rig() -> Rig {
    rig_with(false, Duration::from_secs(10)).await
}

/// `one_stream_edge`: an edge of the old behaviour (serves ONE stream per connection).
async fn rig_with(one_stream_edge: bool, setup: Duration) -> Rig {
    let token = RoutingToken([7u8; 32]);
    let challenge = Challenge { nonce: [0x33; 16], difficulty: 6 };
    let origin_kp = generate_static_keypair();
    let client_kp = generate_static_keypair();
    let mut tasks = Vec::new();

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tasks.push(tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = origin.accept().await else { break };
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    }));

    let state = Arc::new(EdgeState::<Connection>::new());
    let (server, cert) = build_server_endpoint_with_cert().expect("edge");
    let edge_addr = server.local_addr().expect("addr");
    let cap = Capability { token: token.clone(), origin: OriginIdentity(origin_kp.public), edge_addr: edge_addr.to_string() };
    let state_e = state.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(inc) = server.accept().await {
            let state = state_e.clone();
            let chal = challenge.clone();
            tokio::spawn(async move {
                if let Ok(conn) = inc.await {
                    if one_stream_edge {
                        let _ = ct_edge::serve::serve_connection(&conn, &state, &chal).await;
                        conn.closed().await;
                        return;
                    }
                    // The edge's own per-connection loop (what `run_edge` runs per connection).
                    let outcome = serve_agent_connection(&conn, &state, &chal).await;
                    conn.closed().await;
                    for (t, reg) in outcome.registrations {
                        state.remove_registration(&t, reg);
                    }
                }
            });
        }
    }));

    // The agent: registers the token, then serves every stream the edge opens.
    let agent_ep = build_client_endpoint(cert.clone()).expect("agent ep");
    let agent_conn = agent_ep.connect(edge_addr, "localhost").expect("cfg").await.expect("agent conn");
    let (mut rs, mut rr) = agent_conn.open_bi().await.unwrap();
    rs.write_all(b"A").await.unwrap();
    rs.write_all(&token.0).await.unwrap();
    rs.finish().unwrap();
    assert_eq!(rr.read_to_end(8).await.unwrap(), b"OK");
    let origin_priv = origin_kp.private;
    let metrics = Arc::new(TunnelMetrics::new());
    let gate = Arc::new(ct_agent::local_auth::LocalAuthGate::from_env(None, |_| None).unwrap().0);
    tasks.push(tokio::spawn(async move {
        let _keep = agent_ep;
        while let Ok((s, r)) = agent_conn.accept_bi().await {
            let (m, g) = (Arc::clone(&metrics), Arc::clone(&gate));
            tokio::spawn(async move {
                let _ = ct_agent::serve::serve_noise_stream(s, r, origin_addr, &[origin_priv], m, &g).await;
            });
        }
    }));

    // The client's local forward port.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    tasks.push(tokio::spawn(async move {
        let _ = client_forward(listener, edge_addr, cert, token, cap, client_kp.private, setup).await;
    }));
    Rig { local, tasks }
}

/// One local connection: send `payload`, half-close, read the echo back.
async fn roundtrip(local: std::net::SocketAddr, payload: Vec<u8>) -> Vec<u8> {
    let mut s = TcpStream::connect(local).await.unwrap();
    let (mut r, mut w) = s.split();
    let write = async {
        w.write_all(&payload).await.unwrap();
        w.shutdown().await.unwrap();
    };
    let read = async {
        let mut out = Vec::new();
        r.read_to_end(&mut out).await.unwrap();
        out
    };
    tokio::time::timeout(DEADLINE, async { tokio::join!(write, read).1 }).await.expect("roundtrip timed out")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sequential_local_connections_all_work_over_the_shared_connection_1259() {
    let rig = rig().await;
    for i in 0..20u8 {
        let payload = vec![i; 1000 + i as usize];
        assert_eq!(roundtrip(rig.local, payload.clone()).await, payload, "request {i}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_local_connections_all_work_over_the_shared_connection_1259() {
    let rig = rig().await;
    let mut set = tokio::task::JoinSet::new();
    for i in 0..40u8 {
        let local = rig.local;
        set.spawn(async move {
            let payload = vec![i; 5000];
            assert_eq!(roundtrip(local, payload.clone()).await, payload, "request {i}");
        });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_transfer_and_further_connections_run_side_by_side_1259() {
    let rig = rig().await;
    let big: Vec<u8> = (0..8_000_000u32).map(|n| (n % 251) as u8).collect();
    let local = rig.local;
    let big_task = tokio::spawn({
        let big = big.clone();
        async move { roundtrip(local, big).await }
    });
    // While the large transfer is running, further local connections must not wait for it.
    for i in 0..5u8 {
        let payload = vec![i; 300];
        assert_eq!(roundtrip(rig.local, payload.clone()).await, payload, "small request {i}");
    }
    assert!(big_task.await.unwrap() == big, "large transfer arrived intact");
}

/// An edge that still serves one stream per connection (any release before this fix) must not
/// break the client: the second local connection fails its setup on the shared connection, and
/// the client dials again and succeeds on a fresh one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_dials_again_when_setup_fails_on_a_reused_connection_1259() {
    let rig = rig_with(true, Duration::from_secs(2)).await;
    for i in 0..3u8 {
        let payload = vec![i; 2000];
        assert_eq!(roundtrip(rig.local, payload.clone()).await, payload, "request {i} against a one-stream edge");
    }
}
