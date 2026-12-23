//! How a channel relay ends: a QUIC leg is not closed before its peer has every relayed byte
//! (#1254), and a leg whose partner is gone does not stay behind (#1253).
use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Which completer runs the pair: the `:4436` loop's own, or the one shared with `:443`/WS.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Completer {
    QuicNative,
    Unified,
}

/// One admitted QUIC pair (A initiates, B accepts) with its completer running.
struct QuicPair {
    a: quinn::Connection,
    b: quinn::Connection,
    relay: tokio::task::JoinHandle<Result<(), String>>,
    /// Outlives the relay, as the edge's endpoint does: it is what sends the closes.
    _edge: quinn::Endpoint,
}

fn unify(m: AdmittedMember) -> AdmittedStreamMember<BoxedChannelStream> {
    let AdmittedMember { conn, send, req, operator, noise, attest, observed, _permit } = m;
    AdmittedStreamMember {
        stream: Box::pin(QuicBi::admission(conn.clone(), send)),
        conn: Some(conn),
        req,
        operator,
        noise,
        attest,
        observed,
        session: SessionSource::QuicNextBiStream,
        leg: None,
        _permit,
    }
}

async fn quic_pair(completer: Completer) -> QuicPair {
    let pk = operator_pubkey();
    let channel = [0x54u8; 32];
    let (server, cert) = build_server_endpoint_with_cert().expect("server");
    let addr = server.local_addr().expect("addr");
    let edge = server.clone();
    let relay = tokio::spawn(async move {
        let authorize = move |c: ChannelId, _h: [u8; 32]| async move { (c.0 == channel).then_some((pk, None, None)) };
        let a = accept_member(&server, 500, &authorize).await.map_err(|e| e.to_string())?;
        let b = accept_member(&server, 500, &authorize).await.map_err(|e| e.to_string())?;
        let done = match completer {
            Completer::QuicNative => finish_relay_pair(a, b, 500).await,
            Completer::Unified => finish_relay_pair_over_streams(unify(a), unify(b), 500).await,
        };
        done.map(|_| ()).map_err(|e| e.to_string())
    });
    let join = |seed: u8, dir: Direction| {
        let cert = cert.clone();
        async move {
            let holder = holder_sk(seed);
            let req = ChannelJoinRequest {
                grant: grant_h(channel, &holder, dir, 1_000),
                endpoint: format!("203.0.113.{seed}:7001"),
            };
            let conn = build_client_endpoint(cert)
                .expect("client")
                .connect(addr, "localhost")
                .expect("cfg")
                .await
                .expect("conn");
            let ack = present_join(&conn, &req.encode(), &holder).await;
            assert!(ack.starts_with(b"OK"), "admitted: {:?}", String::from_utf8_lossy(&ack));
            conn
        }
    };
    let (a, b) = tokio::join!(join(1, Direction::Initiate), join(2, Direction::Accept));
    QuicPair { a, b, relay, _edge: edge }
}

fn payload(len: usize) -> Vec<u8> {
    (0..len as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect()
}

/// One transfer in which both members half-close: the receiver before it reads anything, the
/// sender right after its last byte. Returns what arrived, or how the read ended instead.
async fn both_half_closed(completer: Completer, initiator_sends: bool, data: &[u8]) -> Result<Vec<u8>, String> {
    let QuicPair { a, b, relay, _edge } = quic_pair(completer).await;
    let send_all = |mut s: quinn::SendStream| async move {
        s.write_all(data).await.map_err(|e| format!("write: {e}"))?;
        s.finish().map_err(|e| format!("finish: {e}"))
    };
    let (mut a_send, mut a_recv) = a.open_bi().await.expect("a opens");
    let got = if initiator_sends {
        let receive = async {
            let (mut s, mut r) = b.accept_bi().await.map_err(|e| format!("accept: {e}"))?;
            s.finish().expect("b half-closes");
            r.read_to_end(usize::MAX).await.map_err(|e| format!("read: {e:?}"))
        };
        tokio::try_join!(send_all(a_send), receive)?.1
    } else {
        a_send.finish().expect("a half-closes");
        let send = async {
            let (s, _r) = b.accept_bi().await.map_err(|e| format!("accept: {e}"))?;
            send_all(s).await
        };
        tokio::try_join!(send, async { a_recv.read_to_end(usize::MAX).await.map_err(|e| format!("read: {e:?}")) })?.1
    };
    a.close(0u32.into(), b"done");
    b.close(0u32.into(), b"done");
    tokio::time::timeout(Duration::from_secs(5), relay).await.expect("the relay ends once both members left").unwrap()?;
    Ok(got)
}

async fn every_byte_arrives_100_times(completer: Completer, initiator_sends: bool) {
    const RUNS: usize = 100;
    let data = payload(200 * 1024);
    let mut lost = Vec::new();
    for run in 0..RUNS {
        match tokio::time::timeout(Duration::from_secs(20), both_half_closed(completer, initiator_sends, &data)).await {
            Ok(Ok(got)) if got == data => {}
            Ok(Ok(got)) => lost.push(format!("run {run}: {} of {} bytes", got.len(), data.len())),
            Ok(Err(e)) => lost.push(format!("run {run}: {e}")),
            Err(_) => lost.push(format!("run {run}: timed out")),
        }
    }
    assert!(lost.is_empty(), "{completer:?}: {} of {RUNS} runs lost data, first: {}", lost.len(), lost[0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_sides_half_closed_lose_nothing_quic_native_initiator_sends_1254() {
    every_byte_arrives_100_times(Completer::QuicNative, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_sides_half_closed_lose_nothing_quic_native_acceptor_sends_1254() {
    every_byte_arrives_100_times(Completer::QuicNative, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_sides_half_closed_lose_nothing_unified_initiator_sends_1254() {
    every_byte_arrives_100_times(Completer::Unified, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_sides_half_closed_lose_nothing_unified_acceptor_sends_1254() {
    every_byte_arrives_100_times(Completer::Unified, false).await;
}

/// A reader that takes a small window at a time, with pauses, keeps its leg until it has read
/// everything -- long after both pumps are through and the last bytes sit in the edge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_quic_reader_keeps_its_leg_until_the_last_byte_1254() {
    for completer in [Completer::QuicNative, Completer::Unified] {
        let data = payload(256 * 1024);
        let QuicPair { a, b, relay, _edge } = quic_pair(completer).await;
        b.set_receive_window(quinn::VarInt::from_u32(32 * 1024));
        let (mut a_send, _a_recv) = a.open_bi().await.expect("a opens");
        let sent = data.clone();
        let sender = tokio::spawn(async move {
            a_send.write_all(&sent).await.expect("a writes");
            a_send.finish().expect("a finishes");
        });
        let (mut s, mut r) = b.accept_bi().await.expect("b accepts");
        s.finish().expect("b half-closes");
        let mut got = Vec::new();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            tokio::time::sleep(Duration::from_millis(700)).await;
            match r.read(&mut buf).await {
                Ok(Some(n)) => got.extend_from_slice(&buf[..n]),
                Ok(None) => break,
                Err(e) => panic!("{completer:?}: the edge cut a slow reader after {} of {} bytes: {e}", got.len(), data.len()),
            }
        }
        assert!(got == data, "{completer:?}: {} of {} bytes", got.len(), data.len());
        sender.await.unwrap();
        drop((a, b, s, r));
        let _ = tokio::time::timeout(Duration::from_secs(20), relay).await.expect("the relay ends");
    }
}

/// The same for bytes that already are at the reader's end: acknowledged, but not read until
/// after the edge has given up waiting for the reader to close.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quic_reader_that_reads_late_still_gets_everything_1254() {
    for completer in [Completer::QuicNative, Completer::Unified] {
        let data = payload(200 * 1024);
        let QuicPair { a, b, relay, _edge } = quic_pair(completer).await;
        let (mut a_send, _a_recv) = a.open_bi().await.expect("a opens");
        a_send.write_all(&data).await.expect("a writes");
        a_send.finish().expect("a finishes");
        let (mut s, mut r) = b.accept_bi().await.expect("b accepts");
        s.finish().expect("b half-closes");
        tokio::time::timeout(Duration::from_secs(10), relay).await.expect("the edge does not wait forever").unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let got = r.read_to_end(usize::MAX).await.expect("the bytes outlive the connection");
        assert!(got == data, "{completer:?}: {} of {} bytes", got.len(), data.len());
    }
}

// ---- #1253: `:443` legs. In-memory connections on a paused clock; `path_cut.rs` does the same
// against a real kernel.

/// The longest a leg may outlive its partner.
const ORPHAN_BOUND: Duration = Duration::from_secs(30);

/// A path that has been dead since `cut` was set.
fn path_cut_by(cut: std::sync::Arc<std::sync::atomic::AtomicBool>) -> PathWatch {
    PathWatch::with(
        move || {
            let outstanding = cut.load(std::sync::atomic::Ordering::Relaxed);
            Some(crate::path_watch::PathSample { outstanding, silent_for: Duration::from_secs(86_400) })
        },
        crate::path_watch::PATH_DEAD_AFTER,
        Duration::from_secs(1),
    )
}

/// The edge's end of a member's connection, telling when the edge has let go of it.
struct Socket(tokio::io::DuplexStream, #[allow(dead_code)] tokio::sync::oneshot::Sender<()>);
type Released = tokio::sync::oneshot::Receiver<()>;

impl AsyncRead for Socket {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// A pumped member as `admit_and_pair_on_boxed_stream` builds it, with its client's end.
fn pumped_member(
    seed: u8,
    direction: Direction,
    path: Option<PathWatch>,
) -> (tokio::io::DuplexStream, Released, AdmittedStreamMember<BoxedChannelStream>) {
    let (client, real) = tokio::io::duplex(64 * 1024);
    let (tell, released) = tokio::sync::oneshot::channel();
    let (_liveness, dead) = ParkLiveness::monitored();
    let parked = spawn_park_keepalive_pump(Box::pin(Socket(real, tell)), true, dead, path);
    let leg = Some(parked.watch());
    let member = AdmittedStreamMember {
        stream: Box::pin(parked) as BoxedChannelStream,
        req: ChannelJoinRequest {
            grant: grant_h([0x53u8; 32], &holder_sk(seed), direction, 1_000_000),
            endpoint: "relay-only".to_string(),
        },
        operator: operator_pubkey(),
        noise: None,
        attest: None,
        observed: "203.0.113.9:9999".parse().unwrap(),
        session: SessionSource::SameStream,
        conn: None,
        leg,
        _permit: None,
    };
    (client, released, member)
}

/// Two pumped members, spliced and past their acks; `path_b` watches B's connection.
struct PumpedPair {
    a: tokio::io::DuplexStream,
    a_released: Released,
    b: tokio::io::DuplexStream,
    b_released: Released,
    splice: tokio::task::JoinHandle<Result<ChannelPairing, BoxError>>,
}

async fn pumped_pair(path_b: Option<PathWatch>) -> PumpedPair {
    let (mut a, a_released, member_a) = pumped_member(1, Direction::Initiate, None);
    let (mut b, b_released, member_b) = pumped_member(2, Direction::Accept, path_b);
    let splice = tokio::spawn(finish_relay_pair_over_streams(member_a, member_b, 500));
    assert!(read_relay_ack_line(&mut a).await.starts_with(b"OK"));
    assert!(read_relay_ack_line(&mut b).await.starts_with(b"OK"));
    PumpedPair { a, a_released, b, b_released, splice }
}

/// How long the edge still holds a connection whose client neither sends nor closes.
async fn held(released: Released) -> Duration {
    let started = tokio::time::Instant::now();
    let _ = tokio::time::timeout(Duration::from_secs(86_400), released).await.expect("the edge never let go of it");
    started.elapsed()
}

#[tokio::test(start_paused = true)]
async fn a_cut_off_partner_frees_both_legs_within_30_s_1253() {
    // `true`: this side ends its session with a half-close, as an agent does once its own
    // dead-peer detection fires. `false`: it knows nothing, stays, and keeps silent.
    for half_close in [true, false] {
        let cut = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut p = pumped_pair(Some(path_cut_by(cut.clone()))).await;
        cut.store(true, std::sync::atomic::Ordering::Relaxed);
        if half_close {
            p.a.shutdown().await.unwrap();
        }
        let started = tokio::time::Instant::now();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(3_600), p.a.read_to_end(&mut rest)).await.expect("a sees the end").unwrap();
        assert!(started.elapsed() <= ORPHAN_BOUND, "half_close {half_close}: {:?}", started.elapsed());
        assert!(held(p.b_released).await <= Duration::from_secs(1), "the dead connection itself is gone as well");
        assert!(held(p.a_released).await <= SPLICE_ENDED_LINGER);
        let err = tokio::time::timeout(Duration::from_secs(1), p.splice)
            .await
            .expect("the completer, and with it both permits, is gone too")
            .unwrap()
            .expect_err("the caller logs why");
        assert!(err.to_string().contains(crate::path_watch::PATH_DEAD), "{err}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_leg_whose_splice_failed_is_closed_even_if_its_client_stays_silent_1253() {
    // What a `:443` member is left with when its QUIC partner timed out: the splice returned an
    // error and dropped this leg.
    let (mut client, released, member) = pumped_member(1, Direction::Initiate, None);
    let mut stream = member.stream;
    stream.write_all(b"OK, and the last bytes").await.unwrap();
    drop(stream);
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut got)).await.expect("EOF at once").unwrap();
    assert_eq!(got, b"OK, and the last bytes", "what was on its way still arrives");
    let held = held(released).await;
    assert!(held <= ORPHAN_BOUND, "held for {held:?}");
}

/// A client that keeps sending when its splice ends still gets what was on its way to it.
#[tokio::test(start_paused = true)]
async fn a_talking_client_gets_its_last_bytes_after_the_splice_ended_1253() {
    let (client, released, member) = pumped_member(1, Direction::Initiate, None);
    let mut stream = member.stream;
    let last = payload(70 * 1024); // more than the connection takes unread, so some stays in the pump
    stream.write_all(&last).await.unwrap();
    drop(stream);
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let talking = tokio::spawn(async move {
        while client_w.write_all(b"more").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    tokio::time::sleep(Duration::from_secs(20)).await;
    let mut got = Vec::new();
    client_r.read_to_end(&mut got).await.unwrap();
    assert!(got == last, "{} of {} bytes", got.len(), last.len());
    let held = held(released).await;
    assert!(held <= ORPHAN_BOUND, "held for {held:?}");
    talking.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_partner_that_hung_up_frees_the_other_leg_after_its_last_bytes_1253() {
    let mut p = pumped_pair(None).await;
    p.a.write_all(b"goodbye").await.unwrap();
    drop(p.a);
    let mut got = Vec::new();
    p.b.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"goodbye");
    // The first answer finds nobody; from then on the edge knows.
    p.b.write_all(b"anyone?").await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), p.splice).await.expect("over").unwrap().expect("an ordinary end");
    let held = held(p.b_released).await;
    assert!(held <= ORPHAN_BOUND, "held for {held:?}");
}

/// Nothing of the above may touch a session that is merely quiet, or half-closed and slow.
#[tokio::test(start_paused = true)]
async fn quiet_and_half_closed_sessions_stay_connected_1253() {
    let alive = path_cut_by(Default::default());
    let PumpedPair { mut a, mut b, splice, .. } = pumped_pair(Some(alive)).await;
    let mut got = [0u8; 4];
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(3_600)).await;
        a.write_all(b"ping").await.unwrap();
        b.read_exact(&mut got).await.unwrap();
        b.write_all(b"pong").await.unwrap();
        a.read_exact(&mut got).await.unwrap();
    }
    // A half-closes and B answers slowly, each pause longer than every new bound.
    a.shutdown().await.unwrap();
    assert_eq!(b.read(&mut got).await.unwrap(), 0);
    for _ in 0..5 {
        tokio::time::sleep(PARK_HALF_CLOSE_LINGER - Duration::from_secs(10)).await;
        b.write_all(b"late").await.unwrap();
        a.read_exact(&mut got).await.expect("the return path of a half-closed session stays open");
    }
    b.shutdown().await.unwrap();
    assert_eq!(a.read(&mut got).await.unwrap(), 0);
    splice.await.unwrap().expect("a clean end");
}
