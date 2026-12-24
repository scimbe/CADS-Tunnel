//! The real client address of a request that reached the control plane through the edge's
//! front door (`ct_common::client_addr` describes the frame and why it is shaped as it is).
//!
//! # What this module decides
//!
//! * **Off (the default).** The control plane serves exactly as before (`axum::serve`), and
//!   every per-address limiter sees the connection's own peer. A PROXY frame sent to it by an
//!   edge that has the feature on would be read as HTTP and refused; the edge checks for that
//!   before it sends anything (see the edge's `client_addr` module) and falls back to plain.
//! * **On (`CT_CP_CLIENT_ADDR=proxy-v2`).** Every accepted connection is checked for a frame
//!   in its first 16 bytes:
//!   - no frame: the connection is served as before, peer = the socket's peer (loopback, the
//!     edge's own calls, an edge that does not send it);
//!   - a frame with a valid MAC under the admin token (or the previous one during a
//!     rotation): the request's `ConnectInfo<SocketAddr>` is the client's address, with port 0;
//!   - a frame that is not valid (another secret, no MAC, a family that carries no address):
//!     the frame is read off the stream and **ignored**, the connection is served with the
//!     socket's peer, and one throttled log line says so, without the address. It is never
//!     refused: a wrong secret on one side must degrade to today's behaviour, not lock out
//!     everybody.
//!
//! Nothing a client sends as a header is ever read as an address; the only input is the frame.
//! The transport peer stays available as [`TransportPeer`] for the one place that logs a
//! caller (`legacy_token_layer`), so that a client's address does not enter a log that
//! carried the edge's.
//!
//! The address is held in the connection task and in the limiters' in-memory tables. It is
//! not written to the database and not logged.

use axum::extract::ConnectInfo;
use axum::Router;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use ct_common::client_addr::{
    parse_header, verify_body, Reject, V2_HEADER_LEN, V2_SIGNATURE,
};

/// How long a connection may stay silent before it is served as plain HTTP, and how long a
/// frame may take to arrive once it has begun.
const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(5);

/// The socket's own peer, as the operating system reports it. With the feature on, the
/// request's `ConnectInfo<SocketAddr>` is the client; this is what it replaced.
#[derive(Clone, Copy, Debug)]
pub struct TransportPeer(pub SocketAddr);

/// The peer to put in a log line: the transport's, never the client's.
pub fn transport_peer(ext: &axum::http::Extensions) -> Option<SocketAddr> {
    ext.get::<TransportPeer>()
        .map(|t| t.0)
        .or_else(|| ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0))
}

/// Whether `addr` is a client address the edge handed over (a verified frame) rather than a
/// socket's own peer: a frame's address carries port 0, which no connected TCP peer has.
pub fn came_in_a_frame(addr: SocketAddr) -> bool {
    addr.port() == 0
}

/// The key a per-address limiter counts a request under: the real client when the frame was
/// accepted, else the connection's peer; IPv4-mapped unmapped, IPv6 per /64.
pub fn limiter_ip(peer: Option<ConnectInfo<SocketAddr>>) -> Option<IpAddr> {
    peer.map(|ConnectInfo(a)| ct_common::client_addr::limiter_key(a.ip()))
}

/// Where the connection loop gets the frame keys it verifies against, asked for at every
/// connection (not once at start), as the other verification sites ask for the previous admin
/// token each time they use it.
#[derive(Clone)]
pub struct KeySource(Arc<dyn Fn() -> Vec<[u8; 32]> + Send + Sync>);

impl KeySource {
    pub fn new(f: impl Fn() -> Vec<[u8; 32]> + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    /// The current admin token's frame key, plus the previous token's while a rotation has one
    /// installed (`key_rotation`), looked up when a connection arrives.
    pub fn following_rotation(current_token: [u8; 32]) -> Self {
        let current = ct_common::client_addr::frame_key(&current_token);
        Self::new(move || {
            let mut keys = vec![current];
            if let Some(prev) = crate::key_rotation::previous_admin_token_copy() {
                keys.push(ct_common::client_addr::frame_key(&prev));
            }
            keys
        })
    }

    fn keys(&self) -> Vec<[u8; 32]> {
        (self.0)()
    }
}

impl From<Vec<[u8; 32]>> for KeySource {
    fn from(keys: Vec<[u8; 32]>) -> Self {
        Self::new(move || keys.clone())
    }
}

// ---- budgets for client addresses ----------------------------------------------------------

/// A /48 holds 65,536 /64s: counted per /64 alone, one site would have 65,536 budgets. The /48
/// gets this many times one address's limit.
pub const SITE_FACTOR: u32 = 16;

/// The per-address budget for **client addresses the edge handed over** (and only those: a
/// request without a frame keeps the limiter it always had, at the limit it always had, keyed by
/// the connection's address -- see the callers). Counted per IPv4 address and per IPv6 /64, and
/// for IPv6 also per /48 at [`SITE_FACTOR`] times the limit. Bounded tables; a source over its
/// limit is never evicted for a fresh one, and when no room can be made fresh sources share one
/// counted overflow bucket (see `KeyedRateLimiter`), so neither memory nor the cost of a call
/// grows with the number of addresses presented.
pub struct ClientBudget {
    per_addr: ct_common::ratelimit::KeyedRateLimiter<IpAddr>,
    per_site: ct_common::ratelimit::KeyedRateLimiter<IpAddr>,
}

impl ClientBudget {
    pub fn new(per_addr: u32, keys: usize) -> Self {
        use ct_common::ratelimit::KeyedRateLimiter;
        Self {
            per_addr: KeyedRateLimiter::with_max_tracked_keys_protecting_penalised(per_addr, keys),
            per_site: KeyedRateLimiter::with_max_tracked_keys_protecting_penalised(per_addr.saturating_mul(SITE_FACTOR), keys),
        }
    }

    /// `ip` as [`ct_common::client_addr::limiter_key`] gives it (IPv4-mapped unmapped, IPv6 /64).
    pub fn allow(&mut self, ip: IpAddr, window: u64) -> bool {
        if !self.per_addr.allow(&ip, window) {
            return false;
        }
        match ip {
            // Only requests the /64 was allowed count against its /48.
            IpAddr::V6(a) => {
                let mut o = a.octets();
                o[6..].fill(0);
                self.per_site.allow(&IpAddr::V6(o.into()), window)
            }
            IpAddr::V4(_) => true,
        }
    }

    pub fn tracked_keys(&self) -> usize {
        self.per_addr.tracked_keys() + self.per_site.tracked_keys()
    }
}

// ---- configuration -------------------------------------------------------------------------

/// What `CT_CP_CLIENT_ADDR` asks for, given the secrets the process holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Setup {
    /// Serve as before.
    Off { why: String },
    /// Accept frames authenticated under these frame keys (derived from the token, current first).
    On { keys: Vec<[u8; 32]> },
}

impl Setup {
    /// The line the process logs once at start. The state is always named.
    pub fn startup_line(&self) -> String {
        match self {
            Setup::Off { why } => format!("ct-control-plane: client address from the edge: OFF ({why})"),
            Setup::On { keys } => format!(
                "ct-control-plane: client address from the edge: ON (PROXY v2 frames authenticated under \
                 CT_CP_EDGE_ADMIN_TOKEN{}; connections without a frame, and frames that do not verify, \
                 are served with the connection's own address)",
                if keys.len() > 1 { " and its PREVIOUS value" } else { "" }
            ),
        }
    }
}

/// Decide from the value of `CT_CP_CLIENT_ADDR` and the admin token(s). A value that asks for
/// the feature but cannot be honoured leaves it **off** and says why: the process keeps serving.
pub fn setup(value: Option<&str>, token: Option<[u8; 32]>, previous: Option<[u8; 32]>) -> Setup {
    let v = value.map(|v| v.trim().to_ascii_lowercase());
    match v.as_deref() {
        None | Some("") | Some("0") | Some("off") | Some("false") => {
            Setup::Off { why: "default; set CT_CP_CLIENT_ADDR=proxy-v2 to enable".to_string() }
        }
        Some("1") | Some("on") | Some("true") | Some("proxy-v2") => match token {
            Some(t) => Setup::On { keys: std::iter::once(t).chain(previous).map(|k| ct_common::client_addr::frame_key(&k)).collect() },
            None => Setup::Off {
                why: "CT_CP_CLIENT_ADDR is set but CT_CP_EDGE_ADMIN_TOKEN is not: frames cannot be authenticated, so none is accepted".to_string(),
            },
        },
        Some(other) => Setup::Off {
            why: format!(
                "CT_CP_CLIENT_ADDR={:?} is not one of proxy-v2, 1, on, true, 0, off, false; treated as off",
                other.chars().take(24).collect::<String>()
            ),
        },
    }
}

// ---- the edge's probe ----------------------------------------------------------------------

/// Where the edge's probe lands (`ct-edge`'s `client_addr::PROBE_PATH`).
pub const PROBE_PATH: &str = "/client-addr/probe";

/// `GET /client-addr/probe`: says which address this request arrived from, as the limiters
/// count it. The edge sends a frame for the unspecified address and asks; it writes frames
/// toward this process only while the answer is that address (so an older control plane, one
/// with the feature off and one with another secret are all told apart from one that works).
/// It tells a caller its own address, nothing else, and keeps and logs nothing.
pub fn probe_router() -> Router {
    Router::new().route(PROBE_PATH, axum::routing::get(probe))
}

async fn probe(peer: Option<ConnectInfo<SocketAddr>>) -> String {
    match peer {
        Some(ConnectInfo(a)) => format!("seen={}\n", a.ip()),
        None => "seen=\n".to_string(),
    }
}

// ---- counters ------------------------------------------------------------------------------

static MODE_ON: AtomicU8 = AtomicU8::new(0);
static FRAMED: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);
static PLAIN: AtomicU64 = AtomicU64::new(0);
static LAST_REFUSED_LOG: AtomicU64 = AtomicU64::new(0);
static UNFRAMED: AtomicU64 = AtomicU64::new(0);
static LAST_UNFRAMED_LOG: AtomicU64 = AtomicU64::new(0);

/// Whether this process serves with the feature on.
pub fn enabled() -> bool {
    MODE_ON.load(Ordering::Relaxed) == 1
}

/// Whether the environment asks for the feature and can honour it (the same decision `main`
/// takes). For gates that must know before the server is built.
pub fn configured_from_env() -> bool {
    matches!(
        setup(
            std::env::var("CT_CP_CLIENT_ADDR").ok().as_deref(),
            crate::service::edge_admin_token_from_env().ok().flatten(),
            None,
        ),
        Setup::On { .. }
    )
}

/// Requests a per-address budget could not attribute to a client (`/status`), with the feature on.
pub fn unframed() -> u64 {
    UNFRAMED.load(Ordering::Relaxed)
}

/// A request reached a per-address budget without a verified frame although the feature is on:
/// the edge does not send it (feature off there, suspended, an older edge), or the request did
/// not come through the front door (loopback, the edge's own calls). It is counted under its
/// connection's address, in a bucket of its own so it cannot use up a framed client's budget, and
/// said once a minute without the address -- it is never silently the shared budget again.
pub fn note_unframed() {
    let n = UNFRAMED.fetch_add(1, Ordering::Relaxed) + 1;
    let now = now_secs();
    let last = LAST_UNFRAMED_LOG.load(Ordering::Relaxed);
    if (last == 0 || now >= last + 60) && LAST_UNFRAMED_LOG.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        let framed = FRAMED.load(Ordering::Relaxed);
        eprintln!(
            "ct-control-plane: {n} request(s) so far reached a per-address budget WITHOUT a verified client address \
             ({framed} connection(s) carried one since start), logged at most once a minute. They are counted \
             under the connection's own address, which behind the edge is one budget for all of them. {}",
            if framed == 0 {
                "No frame has arrived at all: check CT_EDGE_CLIENT_ADDR_TO_CP on the edge and that both admin tokens match."
            } else {
                "The edge sends frames, so these came another way (loopback, the edge's own calls) or the edge suspended them."
            }
        );
    }
}

/// For `/status`: whether the feature is on, connections whose frame verified, connections
/// whose frame was ignored, and connections that carried none.
pub fn counters() -> (bool, u64, u64, u64) {
    (
        MODE_ON.load(Ordering::Relaxed) == 1,
        FRAMED.load(Ordering::Relaxed),
        REFUSED.load(Ordering::Relaxed),
        PLAIN.load(Ordering::Relaxed),
    )
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn note_framed() {
    if FRAMED.fetch_add(1, Ordering::Relaxed) == 0 {
        eprintln!("ct-control-plane: client address from the edge: first verified frame received (the feature works end to end)");
    }
}

fn note_refused(why: Reject) {
    let n = REFUSED.fetch_add(1, Ordering::Relaxed) + 1;
    let now = now_secs();
    let last = LAST_REFUSED_LOG.load(Ordering::Relaxed);
    if (last == 0 || now >= last + 60) && LAST_REFUSED_LOG.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        eprintln!(
            "ct-control-plane: client-address frame IGNORED ({why:?}) -- {n} so far, logged at most once a minute. \
             The request is served with the connection's own address. If the edge sends these, its \
             CT_EDGE_ADMIN_TOKEN differs from this CT_CP_EDGE_ADMIN_TOKEN (or its PREVIOUS value)."
        );
    }
}

// ---- reading the frame ----------------------------------------------------------------------

/// What the first bytes of a connection were.
#[derive(Debug, PartialEq, Eq)]
pub enum Preamble {
    /// No frame; `consumed` are the bytes read to find out and must be served first.
    Plain { consumed: Vec<u8> },
    /// A frame that verified.
    Framed(IpAddr),
    /// A frame that was read off the stream and does not verify.
    Ignored(Reject),
    /// Not servable (a frame that cannot be skipped, or one cut off): close.
    Close,
}

/// Read the connection's preamble. Reads at most the 16 header bytes before it knows whether a
/// frame is there, and the body only when the signature matched, so no HTTP byte is ever lost.
pub async fn read_preamble<S: AsyncRead + Unpin>(s: &mut S, keys: &[[u8; 32]]) -> Preamble {
    read_preamble_within(s, keys, PREAMBLE_TIMEOUT).await
}

async fn read_preamble_within<S: AsyncRead + Unpin>(s: &mut S, keys: &[[u8; 32]], wait: Duration) -> Preamble {
    let mut consumed: Vec<u8> = Vec::new();
    let read = tokio::time::timeout(wait, read_preamble_inner(s, keys, &mut consumed)).await;
    match read {
        Ok(p) => p,
        // Silent for the whole time: serve it as plain HTTP, as hyper would have waited too.
        // Cut off inside a frame: nobody that holds the edge's secret is that slow.
        Err(_) if consumed.is_empty() => Preamble::Plain { consumed },
        Err(_) => Preamble::Close,
    }
}

async fn read_preamble_inner<S: AsyncRead + Unpin>(s: &mut S, keys: &[[u8; 32]], consumed: &mut Vec<u8>) -> Preamble {
    let mut head = [0u8; V2_HEADER_LEN];
    let mut n = 0;
    while n < V2_HEADER_LEN {
        match s.read(&mut head[n..]).await {
            Ok(0) | Err(_) => {
                // EOF or a reset. Inside a frame: close. Otherwise hand back what there was;
                // hyper sees the same end.
                let in_frame = n > 0 && head[..n.min(12)] == V2_SIGNATURE[..n.min(12)];
                return if in_frame { Preamble::Close } else { Preamble::Plain { consumed: std::mem::take(consumed) } };
            }
            Ok(k) => {
                consumed.extend_from_slice(&head[n..n + k]);
                n += k;
            }
        }
        let m = n.min(12);
        if head[..m] != V2_SIGNATURE[..m] {
            return Preamble::Plain { consumed: std::mem::take(consumed) };
        }
    }
    let hdr = match parse_header(&head) {
        Ok(h) => h,
        Err(_) => return Preamble::Close,
    };
    let mut body = vec![0u8; hdr.body_len];
    if s.read_exact(&mut body).await.is_err() {
        return Preamble::Close;
    }
    match verify_body(&hdr, &body, keys) {
        Ok(ip) => Preamble::Framed(ip),
        Err(r) => Preamble::Ignored(r),
    }
}

/// The first bytes already read from a stream, served again before the stream itself.
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self { prefix, pos: 0, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let take = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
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

// ---- serving -------------------------------------------------------------------------------

/// Serve `app` on `listener` the way `axum::serve(..).with_graceful_shutdown(shutdown)` does
/// (HTTP/1.1 with upgrades, a graceful drain when `shutdown` completes), with each
/// connection's preamble read first. Returns once every connection has finished.
pub async fn serve<F>(listener: tokio::net::TcpListener, app: Router, keys: impl Into<KeySource>, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    MODE_ON.store(1, Ordering::Relaxed);
    let keys: KeySource = keys.into();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut tasks = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    tasks.spawn(serve_connection(stream, peer, app.clone(), keys.clone(), stop_rx.clone()));
                }
                // The same posture as axum's: a failed accept (descriptor exhaustion) is
                // retried after a pause, it does not end the server.
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
        }
    }
    drop(listener);
    let _ = stop_tx.send(true);
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn serve_connection(mut stream: TcpStream, peer: SocketAddr, app: Router, keys: KeySource, mut stop: tokio::sync::watch::Receiver<bool>) {
    let (client, consumed) = match read_preamble(&mut stream, &keys.keys()).await {
        Preamble::Plain { consumed } => {
            PLAIN.fetch_add(1, Ordering::Relaxed);
            (peer, consumed)
        }
        Preamble::Framed(ip) => {
            // The edge's own probe (a frame for the unspecified address) is not traffic.
            if !ip.is_unspecified() {
                note_framed();
            }
            (SocketAddr::new(ip, 0), Vec::new())
        }
        Preamble::Ignored(why) => {
            note_refused(why);
            (peer, Vec::new())
        }
        Preamble::Close => {
            note_refused(Reject::Malformed);
            return;
        }
    };
    let io = hyper_util::rt::TokioIo::new(Prefixed::new(stream, consumed));
    let hs = hyper_util::service::TowerToHyperService::new(app);
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
        use hyper::service::Service;
        req.extensions_mut().insert(ConnectInfo(client));
        req.extensions_mut().insert(TransportPeer(peer));
        hs.call(req)
    });
    let conn = hyper::server::conn::http1::Builder::new().serve_connection(io, svc).with_upgrades();
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = async { let _ = stop.wait_for(|stopped| *stopped).await; } => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ct_common::client_addr::{encode_v2, TLV_MAC};
    use tokio::io::AsyncWriteExt;

    const KEY: [u8; 32] = [3; 32];

    async fn run(bytes: Vec<u8>) -> (Preamble, Vec<u8>) {
        let (mut a, mut b) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            a.write_all(&bytes).await.unwrap();
            a.write_all(b"TAIL").await.unwrap();
            drop(a);
        });
        let p = read_preamble(&mut b, &[KEY]).await;
        let mut rest = Vec::new();
        b.read_to_end(&mut rest).await.unwrap();
        (p, rest)
    }

    #[tokio::test]
    async fn setup_states() {
        let t = Some([1u8; 32]);
        assert!(matches!(setup(None, t, None), Setup::Off { .. }));
        assert!(matches!(setup(Some(""), t, None), Setup::Off { .. }));
        assert!(matches!(setup(Some("off"), t, None), Setup::Off { .. }));
        assert!(matches!(setup(Some("proxy-v2"), t, None), Setup::On { keys } if keys.len() == 1));
        assert!(matches!(setup(Some("1"), t, Some([2; 32])), Setup::On { keys } if keys.len() == 2));
        // Asked for, cannot be honoured: off, and the reason is in the line.
        let s = setup(Some("proxy-v2"), None, None);
        assert!(matches!(s, Setup::Off { .. }));
        assert!(s.startup_line().contains("OFF") && s.startup_line().contains("CT_CP_EDGE_ADMIN_TOKEN"));
        // A misspelling is not silently "on" and not silently "off".
        let s = setup(Some("proxy-v3"), t, None);
        assert!(matches!(s, Setup::Off { .. }) && s.startup_line().contains("proxy-v3"));
        assert!(setup(Some("on"), t, None).startup_line().contains("ON"));
    }

    #[tokio::test]
    async fn plain_http_is_returned_whole() {
        let (p, rest) = run(b"GET /healthz HTTP/1.1\r\n\r\n".to_vec()).await;
        match p {
            Preamble::Plain { consumed } => {
                let mut all = consumed;
                all.extend_from_slice(&rest);
                assert_eq!(all, b"GET /healthz HTTP/1.1\r\n\r\nTAIL");
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_short_plain_request_is_not_lost() {
        let (p, rest) = run(b"GET /".to_vec()).await;
        let Preamble::Plain { consumed } = p else { panic!() };
        let mut all = consumed;
        all.extend_from_slice(&rest);
        assert_eq!(all, b"GET /TAIL");
    }

    #[tokio::test]
    async fn a_valid_frame_is_read_off_exactly() {
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let (p, rest) = run(encode_v2(ip, &KEY)).await;
        assert_eq!(p, Preamble::Framed(ip));
        assert_eq!(rest, b"TAIL", "not one byte of the request is eaten or left over");
    }

    #[tokio::test]
    async fn a_frame_under_another_key_is_ignored_and_the_stream_stays_in_step() {
        let (p, rest) = run(encode_v2("203.0.113.9".parse().unwrap(), &[9; 32])).await;
        assert_eq!(p, Preamble::Ignored(Reject::BadMac));
        assert_eq!(rest, b"TAIL");
    }

    #[tokio::test]
    async fn a_frame_without_the_tag_is_ignored() {
        let mut f = V2_SIGNATURE.to_vec();
        f.extend_from_slice(&[0x21, 0x11, 0, 12, 203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
        let (p, rest) = run(f).await;
        assert_eq!(p, Preamble::Ignored(Reject::NoMac));
        assert_eq!(rest, b"TAIL");
        let _ = TLV_MAC;
    }

    #[tokio::test]
    async fn a_frame_that_cannot_be_skipped_closes() {
        let mut f = V2_SIGNATURE.to_vec();
        f.extend_from_slice(&[0x21, 0x11, 0xff, 0xff]);
        let (p, _) = run(f).await;
        assert_eq!(p, Preamble::Close);
    }

    #[tokio::test]
    async fn a_frame_cut_off_closes() {
        let mut f = encode_v2("203.0.113.9".parse().unwrap(), &KEY);
        f.truncate(20);
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&f).await.unwrap();
        drop(a);
        assert_eq!(read_preamble(&mut b, &[KEY]).await, Preamble::Close);
    }

    #[tokio::test]
    async fn silence_is_served_as_plain() {
        let (_a, mut b) = tokio::io::duplex(64);
        assert_eq!(read_preamble_within(&mut b, &[KEY], Duration::from_millis(50)).await, Preamble::Plain { consumed: Vec::new() });
    }

    #[tokio::test]
    async fn a_stalled_frame_closes() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&V2_SIGNATURE[..5]).await.unwrap();
        assert_eq!(read_preamble_within(&mut b, &[KEY], Duration::from_millis(50)).await, Preamble::Close);
    }

    #[test]
    fn the_client_budget_is_bounded_and_a_full_table_does_not_let_new_sources_through_free() {
        let mut b = ClientBudget::new(3, 4);
        // Four sources over their limit fill the table.
        for i in 0..4u8 {
            let ip: IpAddr = format!("198.51.100.{}", 10 + i).parse().unwrap();
            for _ in 0..5 {
                b.allow(ip, 9);
            }
        }
        let passed = (0..300u32).filter(|i| b.allow(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i)), 9)).count();
        assert!(passed <= 3, "{passed} of 300 new sources passed a full table");
        assert!(b.tracked_keys() <= 8, "{}", b.tracked_keys());
    }

    #[test]
    fn an_ipv6_site_is_counted_per_48_at_a_higher_limit() {
        let mut b = ClientBudget::new(2, 1024);
        // 65,536 /64s of one /48, each asking once: each is under its own limit, the /48 as a
        // whole is not.
        let net = |i: u16| -> IpAddr { format!("2001:db8:5:{i:x}::").parse().unwrap() };
        let passed = (0..200u16).filter(|i| b.allow(net(*i), 9)).count();
        assert_eq!(passed as u32, 2 * SITE_FACTOR, "one /48 gets {SITE_FACTOR} addresses' worth, not 200 /64s' worth");
        // Another /48 is untouched.
        assert!(b.allow("2001:db8:6:1::".parse().unwrap(), 9));
        // And an address of the same /64 as one already counted shares that count.
        let mut b = ClientBudget::new(2, 1024);
        assert!(b.allow(net(1), 9));
        assert!(b.allow(net(1), 9));
        assert!(!b.allow(net(1), 9));
    }

    #[test]
    fn a_previous_admin_token_is_looked_up_at_every_connection() {
        // The key source is asked per connection: a rotation installed after the server started
        // is followed without a restart.
        use std::sync::Mutex;
        let current = Arc::new(Mutex::new(vec![[1u8; 32]]));
        let c2 = current.clone();
        let ks = KeySource::new(move || c2.lock().unwrap().clone());
        assert_eq!(ks.keys(), vec![[1u8; 32]]);
        current.lock().unwrap().push([2u8; 32]);
        assert_eq!(ks.keys(), vec![[1u8; 32], [2u8; 32]]);
    }

    #[test]
    fn limiter_ip_is_the_client_per_64() {
        let a = limiter_ip(Some(ConnectInfo("[2001:db8:1:2:aaaa::1]:0".parse().unwrap()))).unwrap();
        let b = limiter_ip(Some(ConnectInfo("[2001:db8:1:2:bbbb::2]:77".parse().unwrap()))).unwrap();
        assert_eq!(a, b);
        assert_eq!(limiter_ip(None), None);
    }

    // ---- the accept loop, with real sockets ----------------------------------------------

    use axum::body::Body;
    use axum::routing::{get, post};
    use axum::http::{Request, StatusCode};

    fn app() -> Router {
        probe_router()
            .route(
                "/who",
                get(|req: Request<Body>| async move {
                    let c = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.to_string()).unwrap_or_default();
                    let t = req.extensions().get::<TransportPeer>().map(|t| t.0.ip().to_string()).unwrap_or_default();
                    format!("client={c} transport={t}")
                }),
            )
            .route("/accounts/open", post(|| async { StatusCode::OK }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    "slow-done"
                }),
            )
            .route(
                "/stream",
                get(|| async {
                    let s = futures::stream::unfold(0u8, |i| async move {
                        if i == 3 {
                            return None;
                        }
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        Some((Ok::<_, std::io::Error>(axum::body::Bytes::from(format!("chunk{i};"))), i + 1))
                    });
                    Body::from_stream(s)
                }),
            )
            .route(
                "/upgrade",
                get(|mut req: Request<Body>| async move {
                    let on = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(up) = on.await {
                            let mut io = hyper_util::rt::TokioIo::new(up);
                            let mut buf = [0u8; 64];
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    axum::http::Response::builder()
                        .status(StatusCode::SWITCHING_PROTOCOLS)
                        .header("connection", "upgrade")
                        .header("upgrade", "echo")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
    }

    struct Server {
        addr: SocketAddr,
        stop: tokio::sync::oneshot::Sender<()>,
        done: tokio::task::JoinHandle<std::io::Result<()>>,
    }

    async fn start(app: Router) -> Server {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = tokio::sync::oneshot::channel::<()>();
        let done = tokio::spawn(serve(listener, app, vec![KEY], async move {
            let _ = rx.await;
        }));
        Server { addr, stop, done }
    }

    async fn exchange(addr: SocketAddr, preamble: Vec<u8>, request: &str) -> String {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&preamble).await.unwrap();
        c.write_all(request.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut out)).await.unwrap().unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    fn get_req(path: &str, extra: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nHost: cp.example\r\nConnection: close\r\n{extra}\r\n")
    }

    #[tokio::test]
    async fn a_framed_connection_is_served_with_the_clients_address_and_keeps_the_transport_peer() {
        let srv = start(app()).await;
        let r = exchange(srv.addr, encode_v2("203.0.113.9".parse().unwrap(), &KEY), &get_req("/who", "")).await;
        assert!(r.contains("client=203.0.113.9:0 transport=127.0.0.1"), "{r}");
        let _ = srv.stop.send(());
        srv.done.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn headers_a_client_sends_do_not_change_the_address() {
        let srv = start(app()).await;
        let forged = "X-Forwarded-For: 198.51.100.77\r\nForwarded: for=198.51.100.78\r\nX-Real-IP: 198.51.100.79\r\nX-Client-Addr: 198.51.100.80\r\nX-Forwarded-Host: x\r\n";
        // No frame at all.
        let r = exchange(srv.addr, vec![], &get_req("/who", forged)).await;
        assert!(r.contains("client=127.0.0.1:") && !r.contains("198.51.100"), "{r}");
        // A frame, and the headers on top of it.
        let r = exchange(srv.addr, encode_v2("203.0.113.9".parse().unwrap(), &KEY), &get_req("/who", forged)).await;
        assert!(r.contains("client=203.0.113.9:0") && !r.contains("198.51.100"), "{r}");
        let _ = srv.stop.send(());
        srv.done.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_frame_that_does_not_verify_is_ignored_and_the_request_is_still_served() {
        let srv = start(app()).await;
        // Another secret.
        let r = exchange(srv.addr, encode_v2("203.0.113.9".parse().unwrap(), &[9; 32]), &get_req("/who", "")).await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("client=127.0.0.1:"), "{r}");
        // A plain PROXY v2 frame, as an unauthenticated sender writes it.
        let mut f = V2_SIGNATURE.to_vec();
        f.extend_from_slice(&[0x21, 0x11, 0, 12, 203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
        let r = exchange(srv.addr, f, &get_req("/who", "")).await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("client=127.0.0.1:"), "{r}");
        // A frame that cannot be skipped: closed, and the server is still up for the next.
        let mut f = V2_SIGNATURE.to_vec();
        f.extend_from_slice(&[0x21, 0x11, 0xff, 0xff]);
        let r = exchange(srv.addr, f, "").await;
        assert!(r.is_empty(), "{r}");
        let r = exchange(srv.addr, vec![], &get_req("/who", "")).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        let _ = srv.stop.send(());
        srv.done.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn every_request_on_a_keep_alive_connection_has_the_clients_address() {
        let srv = start(app()).await;
        let mut c = TcpStream::connect(srv.addr).await.unwrap();
        c.write_all(&encode_v2("203.0.113.9".parse().unwrap(), &KEY)).await.unwrap();
        for _ in 0..3 {
            c.write_all(b"GET /who HTTP/1.1\r\nHost: cp.example\r\n\r\n").await.unwrap();
            let mut buf = [0u8; 512];
            let n = c.read(&mut buf).await.unwrap();
            let r = String::from_utf8_lossy(&buf[..n]);
            assert!(r.contains("client=203.0.113.9:0"), "{r}");
        }
        let _ = srv.stop.send(());
        drop(c);
        srv.done.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn two_clients_behind_the_edge_have_a_budget_each() {
        let app = crate::service::with_unauth_write_limit_clock(app(), 2, ct_common::ratelimit::Clock::fixed(1_000_020_000));
        let srv = start(app).await;
        let post = "POST /accounts/open HTTP/1.1\r\nHost: cp.example\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let a = encode_v2("203.0.113.5".parse().unwrap(), &KEY);
        let b = encode_v2("203.0.113.6".parse().unwrap(), &KEY);
        let status = |r: &str| r.split_whitespace().nth(1).unwrap_or("").to_string();
        assert_eq!(status(&exchange(srv.addr, a.clone(), post).await), "200");
        assert_eq!(status(&exchange(srv.addr, a.clone(), post).await), "200");
        assert_eq!(status(&exchange(srv.addr, a.clone(), post).await), "429", "A is over its budget");
        assert_eq!(status(&exchange(srv.addr, b.clone(), post).await), "200", "B is not locked out by A");
        // IPv6: any address in A's /64 is A.
        let v6a = encode_v2("2001:db8:1:2::1".parse().unwrap(), &KEY);
        let v6b = encode_v2("2001:db8:1:2:ffff::9".parse().unwrap(), &KEY);
        let v6c = encode_v2("2001:db8:1:3::1".parse().unwrap(), &KEY);
        assert_eq!(status(&exchange(srv.addr, v6a, post).await), "200");
        assert_eq!(status(&exchange(srv.addr, v6b.clone(), post).await), "200");
        assert_eq!(status(&exchange(srv.addr, v6b, post).await), "429", "the same /64");
        assert_eq!(status(&exchange(srv.addr, v6c, post).await), "200", "another /64");
        let _ = srv.stop.send(());
        srv.done.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_upgrade_after_the_frame_carries_bytes_both_ways() {
        let srv = start(app()).await;
        let mut c = TcpStream::connect(srv.addr).await.unwrap();
        c.write_all(&encode_v2("203.0.113.9".parse().unwrap(), &KEY)).await.unwrap();
        c.write_all(b"GET /upgrade HTTP/1.1\r\nHost: cp.example\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
        c.write_all(b"ping-over-the-upgrade").await.unwrap();
        let mut echo = [0u8; 21];
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut echo)).await.unwrap().unwrap();
        assert_eq!(&echo, b"ping-over-the-upgrade");
        drop(c);
        let _ = srv.stop.send(());
        srv.done.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_long_poll_and_a_streamed_body_are_not_disturbed() {
        let srv = start(app()).await;
        let f = encode_v2("203.0.113.9".parse().unwrap(), &KEY);
        let t = std::time::Instant::now();
        let r = exchange(srv.addr, f.clone(), &get_req("/slow", "")).await;
        assert!(r.contains("slow-done") && t.elapsed() >= Duration::from_millis(1100), "{r}");
        let r = exchange(srv.addr, f, &get_req("/stream", "")).await;
        // chunked: the three chunks arrive in order, each in its own piece of the body.
        assert!(r.contains("chunk0;") && r.contains("chunk1;") && r.contains("chunk2;"), "{r}");
        let _ = srv.stop.send(());
        srv.done.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn shutdown_drains_a_request_in_flight_and_then_returns() {
        let srv = start(app()).await;
        let addr = srv.addr;
        let req = tokio::spawn(async move {
            exchange(addr, encode_v2("203.0.113.9".parse().unwrap(), &KEY), &get_req("/slow", "")).await
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = srv.stop.send(());
        let r = req.await.unwrap();
        assert!(r.contains("slow-done"), "the request in flight finishes: {r}");
        tokio::time::timeout(Duration::from_secs(5), srv.done).await.unwrap().unwrap().unwrap();
        assert!(TcpStream::connect(addr).await.is_err(), "and nothing is accepted any more");
    }

    #[tokio::test]
    async fn the_probe_tells_which_address_a_request_is_counted_under() {
        let srv = start(app()).await;
        // What the edge sends: a frame for the unspecified address.
        let r = exchange(srv.addr, encode_v2("0.0.0.0".parse().unwrap(), &KEY), &get_req(PROBE_PATH, "")).await;
        assert!(r.contains("seen=0.0.0.0"), "{r}");
        // Another secret, no frame: the connection's own address.
        let r = exchange(srv.addr, encode_v2("0.0.0.0".parse().unwrap(), &[1; 32]), &get_req(PROBE_PATH, "")).await;
        assert!(r.contains("seen=127.0.0.1"), "{r}");
        let r = exchange(srv.addr, vec![], &get_req(PROBE_PATH, "X-Forwarded-For: 0.0.0.0\r\n")).await;
        assert!(r.contains("seen=127.0.0.1"), "{r}");
        let _ = srv.stop.send(());
        srv.done.await.unwrap().unwrap();
    }
}
