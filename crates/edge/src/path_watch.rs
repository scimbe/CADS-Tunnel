//! Tells a dead TCP path from a quiet or a slow one (#1253).
//!
//! A channel member whose path goes away sends neither FIN nor RST. The kernel then keeps
//! retransmitting to it for about 15 minutes, and nothing the edge reads or writes fails until
//! then, so the partner's half of the relay stayed behind.
//!
//! The rule here is narrow on purpose: a path is dead when the kernel has something outstanding
//! towards the peer and has not heard anything at all from it for [`PATH_DEAD_AFTER`]. So
//! - a quiet peer is never dead: nothing is outstanding. An unanswered TCP keepalive does not
//!   count, because a middlebox may drop those on a healthy connection (see
//!   [`crate::transport::apply_tcp_keepalive`]);
//! - a slow reader is never dead: it closes its receive window but keeps answering the kernel's
//!   window probes. `TCP_USER_TIMEOUT` would not do, it ends such a connection too.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How long a peer may leave outstanding data unanswered. Below the 30 s in which an orphaned
/// relay half has to be gone, and above the seventh retransmission of a typical connection
/// (about 25 s), so an outage that ended before that is noticed as over.
pub(crate) const PATH_DEAD_AFTER: Duration = Duration::from_secs(27);
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// What a leg's end reports when its path was found dead.
pub(crate) const PATH_DEAD: &str = "peer unreachable: outstanding data unanswered for 27 s (#1253)";

/// One look at a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathSample {
    /// Sent data without an ACK, or a window probe without an answer.
    pub outstanding: bool,
    /// Time since anything arrived from the peer, a bare ACK included.
    pub silent_for: Duration,
    /// Something written to the socket has not been acknowledged yet, sent or not.
    pub queued: bool,
    /// Bytes the peer has acknowledged so far.
    pub acked: u64,
}

type Sampler = dyn Fn() -> Option<PathSample> + Send + Sync;

/// Watches one member's socket. Cheap to clone; keeps the socket open, so it must not outlive
/// the leg it watches.
#[derive(Clone)]
pub struct PathWatch {
    sample: Arc<Sampler>,
    dead_after: Duration,
    interval: Duration,
}

impl PathWatch {
    /// `None` where the kernel does not tell (anything but Linux).
    #[cfg(target_os = "linux")]
    pub(crate) fn for_socket(stream: &tokio::net::TcpStream) -> Option<Self> {
        use std::os::fd::AsFd;
        // A descriptor of its own: the stream moves into TLS and hyper, out of reach.
        let fd = stream.as_fd().try_clone_to_owned().ok()?;
        tcp_sample(&fd)?;
        Some(Self::with(move || tcp_sample(&fd), PATH_DEAD_AFTER, SAMPLE_INTERVAL))
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn for_socket(_: &tokio::net::TcpStream) -> Option<Self> {
        None
    }

    pub(crate) fn with(
        sample: impl Fn() -> Option<PathSample> + Send + Sync + 'static,
        dead_after: Duration,
        interval: Duration,
    ) -> Self {
        Self { sample: Arc::new(sample), dead_after, interval }
    }

    /// Resolves once the path is dead; never on a live one.
    pub(crate) async fn dead(&self) {
        let mut tick = tokio::time::interval(self.interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Since when something is outstanding without a sign of life.
        let mut waiting_since: Option<tokio::time::Instant> = None;
        loop {
            tick.tick().await;
            let Some(sample) = (self.sample)() else {
                return std::future::pending().await;
            };
            let now = tokio::time::Instant::now();
            let answered = |since: tokio::time::Instant| sample.silent_for < now - since;
            if !sample.outstanding {
                waiting_since = None;
            } else if waiting_since.is_none_or(answered) {
                waiting_since = Some(now);
            }
            if waiting_since.is_some_and(|since| now - since >= self.dead_after) {
                return;
            }
        }
    }
}

/// Resolves once the peer's kernel has acknowledged everything written to the socket, or has
/// taken nothing of it for `stall`. At once where the kernel does not tell.
pub(crate) async fn delivered(watch: Option<&PathWatch>, stall: Duration) {
    let Some(watch) = watch else { return };
    let mut progress = (0, tokio::time::Instant::now());
    while let Some(sample) = (watch.sample)().filter(|s| s.queued) {
        if sample.acked != progress.0 {
            progress = (sample.acked, tokio::time::Instant::now());
        } else if progress.1.elapsed() >= stall {
            return;
        }
        tokio::time::sleep(watch.interval).await;
    }
}

/// [`PathWatch::dead`] for a leg that may have no watch.
pub(crate) async fn path_dead(watch: Option<&PathWatch>) {
    match watch {
        Some(w) => w.dead().await,
        None => std::future::pending().await,
    }
}

pub(crate) fn path_dead_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, PATH_DEAD)
}

/// Reads `struct tcp_info` of the socket behind `fd`.
#[cfg(target_os = "linux")]
fn tcp_sample(fd: &std::os::fd::OwnedFd) -> Option<PathSample> {
    use std::os::fd::AsRawFd;
    // The struct is kernel ABI and only ever grows at the end. As 32-bit words: byte 3 of word 0
    // is tcpi_probes, 6 tcpi_unacked, 13 tcpi_last_data_recv, 14 tcpi_last_ack_recv (both in ms),
    // 30 and 31 tcpi_bytes_acked (a u64), 36 tcpi_notsent_bytes (Linux 4.6).
    let mut info = [0u32; 37];
    let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
    // SAFETY: `fd` is open for the whole call, and the kernel writes at most `len` bytes into
    // `info`, which is exactly that large and has no invalid bit patterns.
    let rc = unsafe {
        libc::getsockopt(fd.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, info.as_mut_ptr().cast(), &mut len)
    };
    if rc != 0 || (len as usize) < std::mem::size_of_val(&info) {
        return None;
    }
    let probes = info[0].to_ne_bytes()[3];
    let (unacked, notsent) = (info[6], info[36]);
    Some(PathSample {
        // tcpi_probes counts keepalives too, but the kernel sends those only with nothing queued.
        outstanding: unacked > 0 || (probes > 0 && notsent > 0),
        silent_for: Duration::from_millis(info[13].min(info[14]).into()),
        queued: unacked > 0 || notsent > 0,
        // Only ever compared, so the order of the two halves does not matter.
        acked: u64::from(info[30]) << 32 | u64::from(info[31]),
    })
}

/// A stream whose reads fail once its path is dead. Only a read that finds nothing asks, so
/// everything the peer sent before is delivered first.
pub(crate) struct WatchedStream<S> {
    inner: S,
    /// `None` without a watch, and after the verdict.
    dead: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl<S> WatchedStream<S> {
    pub(crate) fn new(inner: S, watch: Option<PathWatch>) -> Self {
        let dead = watch.map(|w| Box::pin(async move { w.dead().await }) as Pin<Box<dyn Future<Output = ()> + Send>>);
        Self { inner, dead }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WatchedStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if let Poll::Ready(r) = Pin::new(&mut self.inner).poll_read(cx, buf) {
            return Poll::Ready(r);
        }
        match self.dead.as_mut().map(|dead| dead.as_mut().poll(cx)) {
            Some(Poll::Ready(())) => {
                self.dead = None;
                Poll::Ready(Err(path_dead_error()))
            }
            _ => Poll::Pending,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WatchedStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::time::Instant;

    /// A socket on tokio's clock whose state the test sets.
    #[derive(Clone)]
    struct FakeSocket(Arc<Mutex<(bool, Instant)>>);

    impl FakeSocket {
        fn new(outstanding: bool) -> Self {
            Self(Arc::new(Mutex::new((outstanding, Instant::now()))))
        }
        fn heard(&self) {
            self.0.lock().unwrap().1 = Instant::now();
        }
        fn outstanding(&self, yes: bool) {
            self.0.lock().unwrap().0 = yes;
        }
        fn watch(&self) -> PathWatch {
            let s = self.0.clone();
            PathWatch::with(
                move || {
                    let (outstanding, heard) = *s.lock().unwrap();
                    Some(PathSample { outstanding, silent_for: heard.elapsed(), queued: outstanding, acked: 0 })
                },
                PATH_DEAD_AFTER,
                SAMPLE_INTERVAL,
            )
        }
    }

    const HOUR: Duration = Duration::from_secs(3_600);

    #[tokio::test(start_paused = true)]
    async fn unanswered_data_ends_the_path_within_30_s_1253() {
        let started = Instant::now();
        tokio::time::timeout(HOUR, FakeSocket::new(true).watch().dead()).await.expect("dead");
        assert!(started.elapsed() >= PATH_DEAD_AFTER && started.elapsed() <= Duration::from_secs(29));
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_peer_is_alive_and_the_first_byte_to_it_starts_the_clock_1253() {
        let socket = FakeSocket::new(false);
        let watch = socket.watch();
        let dead = watch.dead();
        tokio::pin!(dead);
        assert!(tokio::time::timeout(HOUR, &mut dead).await.is_err(), "nothing outstanding for an hour");
        // The last sign of life is an hour old now; that alone must not count against the peer.
        socket.outstanding(true);
        assert!(tokio::time::timeout(PATH_DEAD_AFTER - SAMPLE_INTERVAL, &mut dead).await.is_err());
        assert!(tokio::time::timeout(3 * SAMPLE_INTERVAL, &mut dead).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_keeps_answering_is_alive_however_slow_1253() {
        let socket = FakeSocket::new(true);
        let peer = socket.clone();
        let answers = tokio::spawn(async move {
            loop {
                tokio::time::sleep(PATH_DEAD_AFTER - 2 * SAMPLE_INTERVAL).await;
                peer.heard();
            }
        });
        assert!(tokio::time::timeout(HOUR, socket.watch().dead()).await.is_err());
        answers.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn delivery_is_waited_for_while_the_peer_takes_data_1253() {
        // Takes 100 bytes a minute, 60 times, then `takes_rest` decides about the last ones.
        for takes_rest in [true, false] {
            let started = Instant::now();
            let sample = move || {
                let minutes = (started.elapsed().as_secs() / 60).min(60);
                let queued = minutes < 60 || !takes_rest;
                Some(PathSample { outstanding: queued, silent_for: Duration::ZERO, queued, acked: minutes * 100 })
            };
            let watch = PathWatch::with(sample, PATH_DEAD_AFTER, SAMPLE_INTERVAL);
            tokio::time::timeout(3 * HOUR, delivered(Some(&watch), 5 * Duration::from_secs(60))).await.expect("bounded");
            let expected = HOUR + if takes_rest { Duration::ZERO } else { Duration::from_secs(300) };
            let took = started.elapsed();
            assert!(took >= expected && took <= expected + 2 * SAMPLE_INTERVAL, "{takes_rest}: {took:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_watched_stream_delivers_what_arrived_before_it_fails_1253() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut peer, edge) = tokio::io::duplex(1024);
        let mut edge = WatchedStream::new(edge, Some(FakeSocket::new(true).watch()));
        peer.write_all(b"last words").await.unwrap();
        tokio::time::sleep(HOUR).await;
        let mut got = [0u8; 10];
        edge.read_exact(&mut got).await.expect("buffered bytes come first");
        assert_eq!(&got, b"last words");
        let err = edge.read_u8().await.expect_err("then the dead path");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    /// The real kernel: a reader that stops reading fills both socket buffers and closes its
    /// window, and still is not taken for dead. The bound is shortened so that the stall is
    /// several times longer than it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_stalled_tcp_reader_is_not_dead_1253() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut reader = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (mut writer, _) = listener.accept().await.unwrap();
        let mut watch = PathWatch::for_socket(&writer).expect("TCP_INFO");
        (watch.dead_after, watch.interval) = (Duration::from_secs(1), Duration::from_millis(20));

        const LEN: usize = 32 * 1024 * 1024;
        let sent = tokio::spawn(async move { writer.write_all(&vec![7u8; LEN]).await.map(|()| writer) });
        assert!(tokio::time::timeout(Duration::from_secs(6), watch.dead()).await.is_err(), "a slow reader is alive");
        assert!(!sent.is_finished(), "the window really was closed");
        let mut got = vec![0u8; LEN];
        reader.read_exact(&mut got).await.expect("and still gets every byte");
        sent.await.unwrap().unwrap();
    }
}
