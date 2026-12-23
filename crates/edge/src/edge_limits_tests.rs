//! Tests for the connection limits of the QUIC front door: eviction of every registration,
//! admission deadlines, address validation and the per-source allowance. They drive the
//! real accept loop (`serve::quic_accept_loop`) over real QUIC endpoints on loopback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ct_common::pow::{build_request, Challenge};
use ct_common::RoutingToken;
use quinn::Connection;
use rustls::pki_types::CertificateDer;

use crate::serve::{quic_accept_loop, MAX_REGISTRATIONS_PER_CONNECTION};
use crate::source_guard::{RetryPolicy, SourceCap};
use crate::state::{ConnectionCap, EdgeState};
use crate::transport::{build_client_endpoint, build_server_endpoint_with_cert};

struct Edge {
    state: Arc<EdgeState<Connection>>,
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    cap: ConnectionCap,
    _task: tokio::task::JoinHandle<()>,
}

fn start_edge(max_conns: usize, source: Option<SourceCap>, retry: RetryPolicy) -> Edge {
    let state: Arc<EdgeState<Connection>> = Arc::new(EdgeState::new());
    let (server, cert) = build_server_endpoint_with_cert().expect("server");
    let addr = server.local_addr().unwrap();
    let cap = ConnectionCap::new(max_conns);
    let (st, cp) = (state.clone(), cap.clone());
    let task = tokio::spawn(async move {
        quic_accept_loop(
            &server,
            &st,
            Some(&cp),
            source.as_ref(),
            retry,
            0,
            &crate::shutdown::ShutdownSignal::never(),
        )
        .await;
    });
    Edge {
        state,
        addr,
        cert,
        cap,
        _task: task,
    }
}

fn tok(n: u32) -> RoutingToken {
    let mut t = [0u8; 32];
    t[..4].copy_from_slice(&n.to_be_bytes());
    t[31] = 0xA7;
    RoutingToken(t)
}

async fn connect(edge: &Edge) -> (quinn::Endpoint, Connection) {
    let ep = build_client_endpoint(edge.cert.clone()).expect("client");
    let conn = ep
        .connect(edge.addr, "localhost")
        .unwrap()
        .await
        .expect("connect");
    (ep, conn)
}

/// Register `token` on `conn` over a fresh stream; returns the edge's answer.
async fn register(conn: &Connection, token: &RoutingToken) -> Vec<u8> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut msg = vec![b'A'];
    msg.extend_from_slice(&token.0);
    send.write_all(&msg).await.unwrap();
    send.finish().unwrap();
    recv.read_to_end(8).await.unwrap()
}

async fn wait_until(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let r = tokio::time::timeout(Duration::from_secs(secs), async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(r.is_ok(), "timed out waiting for: {what}");
}

// ---- A1: every registration of a connection is evicted when it ends ---------------

#[tokio::test]
async fn every_registration_on_one_connection_is_evicted_when_it_closes() {
    let edge = start_edge(64, None, RetryPolicy::Off);
    let (_ep, conn) = connect(&edge).await;
    let tokens: Vec<_> = (1..=5).map(tok).collect();
    for t in &tokens {
        assert_eq!(register(&conn, t).await, b"OK");
    }
    for t in &tokens {
        assert!(edge.state.is_known(t));
    }
    conn.close(0u32.into(), b"bye");
    wait_until("all five registrations evicted", 5, || {
        tokens.iter().all(|t| !edge.state.is_known(t))
    })
    .await;
}

#[tokio::test]
async fn registrations_per_connection_are_capped_and_the_rest_refused() {
    let edge = start_edge(64, None, RetryPolicy::Off);
    let (_ep, conn) = connect(&edge).await;
    for n in 0..MAX_REGISTRATIONS_PER_CONNECTION as u32 {
        assert_eq!(register(&conn, &tok(n)).await, b"OK", "registration {n}");
    }
    let extra = tok(1000);
    assert_eq!(
        register(&conn, &extra).await,
        b"NO",
        "past the cap nothing is registered"
    );
    assert!(!edge.state.is_known(&extra));
}

// ---- A2: deadlines ----------------------------------------------------------------

/// Open a stream, send `first`, then optionally trickle one byte every 2 s; the edge
/// must close the connection by itself (overall admission deadline 10 s + 3 s grace).
async fn edge_closes_a_stalled_admission(first: &[u8], trickle: bool) {
    let edge = start_edge(64, None, RetryPolicy::Off);
    let (_ep, conn) = connect(&edge).await;
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(first).await.unwrap();
    let c2 = conn.clone();
    let feeder = tokio::spawn(async move {
        if trickle {
            for _ in 0..40 {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if send.write_all(&[0u8]).await.is_err() {
                    return;
                }
            }
        } else {
            // Stay silent but keep the stream and the connection open.
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        drop(c2);
    });
    let closed = tokio::time::timeout(Duration::from_secs(17), conn.closed()).await;
    feeder.abort();
    assert!(
        closed.is_ok(),
        "the edge must close a stalled admission by itself"
    );
    wait_until("permit released", 3, || edge.cap.in_use() == 0).await;
}

#[tokio::test]
async fn silent_peer_after_a_role_byte_is_closed_for_every_role() {
    // 'D' and 'R' had no read deadline at all before.
    edge_closes_a_stalled_admission(b"D", false).await;
}

#[tokio::test]
async fn trickled_bytes_do_not_extend_the_admission_deadline() {
    // 'H' read 32+2+n bytes with no deadline; a byte every 2 s would have kept it
    // open for minutes. One overall deadline ends it at 10 s.
    edge_closes_a_stalled_admission(b"H", true).await;
}

#[tokio::test]
async fn connection_is_closed_after_a_stream_served_without_registration() {
    let edge = start_edge(64, None, RetryPolicy::Off);
    let (_ep, conn) = connect(&edge).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"W").await.unwrap();
    send.finish().unwrap();
    let reply = recv.read_to_end(300).await.unwrap();
    assert!(!reply.is_empty(), "the reply still reaches the peer");
    // The peer keeps the connection open (and its keep-alives running).
    let closed = tokio::time::timeout(Duration::from_secs(8), conn.closed()).await;
    assert!(
        closed.is_ok(),
        "the edge ends a connection nothing will be served on"
    );
    wait_until("permit released", 3, || edge.cap.in_use() == 0).await;
}

#[tokio::test]
async fn a_registered_agent_connection_is_not_cut_while_idle() {
    let edge = start_edge(64, None, RetryPolicy::Off);
    let (_ep, conn) = connect(&edge).await;
    assert_eq!(register(&conn, &tok(1)).await, b"OK");
    tokio::time::sleep(Duration::from_secs(14)).await; // past admission deadline + grace
    assert!(
        conn.close_reason().is_none(),
        "registered agents stay connected"
    );
    assert!(edge.state.is_known(&tok(1)));
}

// ---- A3: address validation -------------------------------------------------------

/// `n` clients whose first datagram reaches the edge from its own source port, but that
/// never receive an answer: the edge sees `n` unvalidated Initials, like a flood of
/// forged-source packets (nobody ever answers a Retry or a handshake flight).
async fn silent_initials(edge: &Edge, n: usize) -> Vec<quinn::Endpoint> {
    let mut keep = Vec::new();
    for _ in 0..n {
        let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = edge.addr;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            if let Ok((len, _)) = front.recv_from(&mut buf).await {
                let _ = back.send_to(&buf[..len], server).await;
            }
            tokio::time::sleep(Duration::from_secs(40)).await; // never answers
        });
        let ep = build_client_endpoint(edge.cert.clone()).unwrap();
        let connecting = ep.connect(front_addr, "localhost").unwrap();
        tokio::spawn(async move {
            let _ = connecting.await;
        });
        keep.push(ep);
    }
    keep
}

#[tokio::test]
async fn unvalidated_initials_hold_no_permit_when_address_validation_is_demanded() {
    let before = crate::source_guard::quic_retries_sent();
    let edge = start_edge(1000, None, RetryPolicy::AboveFillPercent(0));
    let _clients = silent_initials(&edge, 60).await;
    wait_until("retries sent", 5, || {
        crate::source_guard::quic_retries_sent() >= before + 60
    })
    .await;
    assert_eq!(
        edge.cap.in_use(),
        0,
        "no permit is taken for a peer that did not validate its address"
    );
}

#[tokio::test]
async fn without_address_validation_unvalidated_initials_do_hold_permits() {
    // The control for the test above: this is the weakness being closed.
    let edge = start_edge(1000, None, RetryPolicy::Off);
    let _clients = silent_initials(&edge, 60).await;
    wait_until("permits taken", 5, || edge.cap.in_use() >= 50).await;
}

#[tokio::test]
async fn real_clients_still_connect_when_address_validation_is_demanded() {
    let edge = start_edge(1000, None, RetryPolicy::AboveFillPercent(0));
    let (_ep, conn) = connect(&edge).await;
    assert_eq!(register(&conn, &tok(1)).await, b"OK");
}

// ---- A4: per-source allowance -----------------------------------------------------

#[tokio::test]
async fn a_source_at_its_allowance_of_unadmitted_connections_is_refused() {
    let source = SourceCap::new(5);
    let edge = start_edge(1000, Some(source.clone()), RetryPolicy::Off);
    let mut idle = Vec::new();
    for _ in 0..5 {
        idle.push(connect(&edge).await); // handshake done, nothing said: unadmitted
    }
    wait_until("five counted", 3, || {
        source.held_by(IpAddr::V4(Ipv4Addr::LOCALHOST)) == 5
    })
    .await;
    let (_ep, sixth) = connect(&edge).await; // the handshake itself still completes ...
    let closed = tokio::time::timeout(Duration::from_secs(3), sixth.closed()).await;
    assert!(closed.is_ok(), "... and the edge closes it at once");
    assert!(source.shed_total() >= 1);
}

#[tokio::test]
async fn registered_agents_do_not_count_against_the_source() {
    let source = SourceCap::new(3);
    let edge = start_edge(1000, Some(source.clone()), RetryPolicy::Off);
    let mut conns = Vec::new();
    for n in 0..20u32 {
        let c = connect(&edge).await;
        assert_eq!(
            register(&c.1, &tok(n)).await,
            b"OK",
            "agent {n} from the same address"
        );
        conns.push(c);
    }
    assert_eq!(source.held_by(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0);
    for n in 0..20u32 {
        assert!(edge.state.is_known(&tok(n)));
    }
}

/// An echoing agent registered through the real accept loop.
async fn start_echo_agent(edge: &Edge, token: &RoutingToken) -> (quinn::Endpoint, Connection) {
    let (ep, conn) = connect(edge).await;
    assert_eq!(register(&conn, token).await, b"OK");
    let c = conn.clone();
    tokio::spawn(async move {
        while let Ok((mut send, mut recv)) = c.accept_bi().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok(Some(n)) = recv.read(&mut buf).await {
                    if send.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = send.finish();
            });
        }
    });
    (ep, conn)
}

/// One client rendezvous through the edge, echo round trip; the relay stays open.
async fn client_roundtrip(
    edge: &Edge,
    token: &RoutingToken,
) -> (quinn::Endpoint, Connection, quinn::SendStream) {
    let (ep, conn) = connect(edge).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"C").await.unwrap();
    let mut chal = [0u8; 17];
    recv.read_exact(&mut chal).await.unwrap();
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&chal[..16]);
    let ch = Challenge {
        nonce,
        difficulty: chal[16],
    };
    send.write_all(&build_request(&ch, token).unwrap())
        .await
        .unwrap();
    send.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(20), recv.read_exact(&mut echo))
        .await
        .expect("echo in time")
        .unwrap();
    assert_eq!(&echo, b"ping");
    (ep, conn, send)
}

#[tokio::test]
async fn one_hundred_fifty_legitimate_clients_from_one_address_all_work() {
    let source = SourceCap::new(crate::source_guard::DEFAULT_MAX_UNADMITTED_PER_SOURCE as usize);
    let edge = Arc::new(start_edge(
        4096,
        Some(source.clone()),
        RetryPolicy::AboveFillPercent(10),
    ));
    // Three agents (an agent grants 100 concurrent relay streams by default).
    let tokens = [tok(7), tok(8), tok(9)];
    let mut _agents = Vec::new();
    for t in &tokens {
        _agents.push(start_echo_agent(&edge, t).await);
    }
    let mut tasks = Vec::new();
    for i in 0..150 {
        let (e, t) = (edge.clone(), tokens[i % 3].clone());
        tasks.push(tokio::spawn(async move { client_roundtrip(&e, &t).await }));
    }
    let mut live = Vec::new();
    for t in tasks {
        live.push(t.await.expect("a legitimate client was refused"));
    }
    assert_eq!(live.len(), 150);
    assert_eq!(
        source.shed_total(),
        0,
        "nobody from the shared address was shed"
    );
    assert_eq!(
        source.held_by(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        "established relays do not count"
    );
}

#[tokio::test]
async fn established_relays_do_not_count_even_with_a_tiny_allowance() {
    // Allowance 4, 150 relays held open at the same time, started one after the other:
    // possible only because an established relay stops counting.
    let source = SourceCap::new(4);
    let edge = start_edge(4096, Some(source.clone()), RetryPolicy::Off);
    let tokens = [tok(7), tok(8), tok(9)];
    let mut _agents = Vec::new();
    for t in &tokens {
        _agents.push(start_echo_agent(&edge, t).await);
    }
    let mut live = Vec::new();
    for i in 0..150 {
        live.push(client_roundtrip(&edge, &tokens[i % 3]).await);
    }
    assert_eq!(source.shed_total(), 0);
    assert_eq!(source.held_by(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0);
}

// ---- #1259 / #11: further streams on one connection ----------------------------------

/// One more client stream on an existing connection, up to a held echo round trip.
async fn client_stream(
    conn: &Connection,
    token: &RoutingToken,
    wait: Duration,
) -> Option<(quinn::SendStream, quinn::RecvStream)> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"C").await.unwrap();
    let mut chal = [0u8; 17];
    tokio::time::timeout(wait, recv.read_exact(&mut chal)).await.ok()?.ok()?;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&chal[..16]);
    let ch = Challenge { nonce, difficulty: chal[16] };
    send.write_all(&build_request(&ch, token).unwrap()).await.unwrap();
    send.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    tokio::time::timeout(wait, recv.read_exact(&mut echo)).await.ok()?.ok()?;
    (&echo == b"ping").then_some((send, recv))
}

#[tokio::test]
async fn a_client_connection_serves_further_streams_while_the_first_is_still_relaying_1259() {
    let edge = start_edge(64, None, RetryPolicy::Off);
    let token = tok(40);
    let _agent = start_echo_agent(&edge, &token).await;
    let (_ep, conn) = connect(&edge).await;
    let mut held = Vec::new();
    for _ in 0..10 {
        held.push(client_stream(&conn, &token, Duration::from_secs(10)).await.expect("stream served"));
    }
    // And after the others have ended and the linger of a non-client connection has passed.
    drop(held);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(conn.close_reason().is_none(), "a connection that carried a client is kept for its next stream");
    assert!(client_stream(&conn, &token, Duration::from_secs(10)).await.is_some());
}

#[tokio::test]
async fn streams_per_connection_are_limited_and_the_limit_frees_up_again_1259() {
    let edge = start_edge(64, None, RetryPolicy::Off);
    let token = tok(41);
    let _agent = start_echo_agent(&edge, &token).await;
    let (_ep, conn) = connect(&edge).await;
    let mut held = Vec::new();
    for i in 0..crate::serve::MAX_CONCURRENT_STREAMS_PER_CONNECTION {
        held.push(client_stream(&conn, &token, Duration::from_secs(20)).await.unwrap_or_else(|| panic!("stream {i}")));
    }
    assert!(
        client_stream(&conn, &token, Duration::from_secs(2)).await.is_none(),
        "the stream above the per-connection limit is not served while the others run"
    );
    held.pop(); // one ends ...
    assert!(client_stream(&conn, &token, Duration::from_secs(10)).await.is_some(), "... and the limit frees up");
}

#[tokio::test]
async fn a_registered_agent_can_still_open_control_streams_after_a_long_idle_time_11() {
    let edge = start_edge(64, None, RetryPolicy::Off);
    let (_ep, conn) = connect(&edge).await;
    assert_eq!(register(&conn, &tok(42)).await, b"OK");
    // Longer than the admission timeout the accept used to be bounded by.
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(register(&conn, &tok(43)).await, b"OK", "a second registration is still accepted");
    assert!(edge.state.is_known(&tok(43)));
}

// ---- no registration outlives its connection -------------------------------------------

#[tokio::test]
async fn a_registration_whose_ok_cannot_be_delivered_is_evicted() {
    let edge = start_edge(64, None, RetryPolicy::Off);
    // A peer that grants no receive window: the edge registers it, then cannot write `OK`.
    let ep = crate::transport::build_client_endpoint_with_window(edge.cert.clone(), 0).expect("client");
    let conn = ep.connect(edge.addr, "localhost").unwrap().await.expect("connect");
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    let mut msg = vec![b'A'];
    msg.extend_from_slice(&tok(60).0);
    send.write_all(&msg).await.unwrap();
    send.finish().unwrap();
    wait_until("registered", 5, || edge.state.is_known(&tok(60))).await;
    // The connection stays open (this peer is alive and just does not read); the registration
    // must still go once the OK could not be delivered.
    wait_until("evicted after the OK timed out", 20, || !edge.state.is_known(&tok(60))).await;
    drop(conn);
}

#[tokio::test]
async fn a_registration_on_a_later_stream_is_evicted_when_the_first_stream_fails() {
    let edge = start_edge(64, None, RetryPolicy::Off);
    let (_ep, conn) = connect(&edge).await;
    // First stream: a role byte and then silence -- fails at the admission deadline.
    let (mut s1, _r1) = conn.open_bi().await.unwrap();
    s1.write_all(b"D").await.unwrap();
    // Second stream registers at once.
    assert_eq!(register(&conn, &tok(61)).await, b"OK");
    assert!(edge.state.is_known(&tok(61)));
    // The first stream's failure ends the connection; nothing may stay registered against it.
    wait_until("evicted", 25, || !edge.state.is_known(&tok(61))).await;
}
