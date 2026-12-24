//! Handing the client's source address to the operator's own control plane.
//!
//! Behind the front door the control plane sees the edge as the peer of every request, so
//! each per-address limit in it is one bucket for the whole internet. When
//! `CT_EDGE_CLIENT_ADDR_TO_CP` is on, the edge writes one PROXY protocol v2 frame
//! (`ct_common::client_addr`) as the first bytes of its connection to the control plane's
//! upstream, authenticated with the admin token the two already share. Nothing else about the
//! relay changes: the stream after the frame is the client's, byte for byte.
//!
//! # Where it goes, and where it never goes
//!
//! Only to the front-door hosts that are the control plane: the Portal host
//! (`CT_EDGE_PORTAL_HOST`, which is also the no-SNI web default) and the admin console host
//! (`CT_EDGE_ADMIN_UI_HOST`). Never to the Auth IdP host, the MASQUE proxy, a Browser-Plane
//! tunnel origin, a mesh-relay peer or the relay gate: an origin is a customer's service, and
//! the operator's control plane is the one party this address is for.
//!
//! # Not sending blind
//!
//! A control plane that does not read the frame (an older build, a rollback, or the feature
//! left off there) answers it with a protocol error, and then every request through this edge
//! to it would fail. So the frame is sent only while a probe says the upstream reads it: a
//! connection with a frame for the unspecified address and a `GET /client-addr/probe`, which
//! must answer that it saw exactly that address. Until the first probe has an answer the frame
//! is sent (a control plane that is simply down is down either way); once a probe says "no",
//! frames stop and the edge connects plain, as it always did, and says so in the log. The probe
//! repeats every [`PROBE_EVERY`] and frames resume when it passes again.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use ct_common::client_addr::encode_v2;

/// How often every upstream is probed.
pub const PROBE_EVERY: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// The path the control plane answers with the address it saw.
pub const PROBE_PATH: &str = "/client-addr/probe";

/// What `CT_EDGE_CLIENT_ADDR_TO_CP` asks for, given the secret the process holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Setup {
    Off { why: String },
    On { key: [u8; 32] },
}

/// Decide from the value of `CT_EDGE_CLIENT_ADDR_TO_CP` and `CT_EDGE_ADMIN_TOKEN`. A value that
/// asks for the feature but cannot be honoured leaves it off and says why.
pub fn setup(value: Option<&str>, token: Option<[u8; 32]>) -> Setup {
    let v = value.map(|v| v.trim().to_ascii_lowercase());
    match v.as_deref() {
        None | Some("") | Some("0") | Some("off") | Some("false") => {
            Setup::Off { why: "default; set CT_EDGE_CLIENT_ADDR_TO_CP=proxy-v2 to enable".to_string() }
        }
        Some("1") | Some("on") | Some("true") | Some("proxy-v2") => match token {
            Some(token) => Setup::On { key: ct_common::client_addr::frame_key(&token) },
            None => Setup::Off {
                why: "CT_EDGE_CLIENT_ADDR_TO_CP is set but CT_EDGE_ADMIN_TOKEN is not a valid token: the frame cannot be authenticated".to_string(),
            },
        },
        Some(other) => Setup::Off {
            why: format!(
                "CT_EDGE_CLIENT_ADDR_TO_CP={:?} is not one of proxy-v2, 1, on, true, 0, off, false; treated as off",
                other.chars().take(24).collect::<String>()
            ),
        },
    }
}

const UNKNOWN: u8 = 0;
const SENDING: u8 = 1;
const SUSPENDED: u8 = 2;

/// What one probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// The upstream took the frame and saw the address in it.
    Reads,
    /// The upstream answered, but with the frame's address not in it: its `CT_CP_EDGE_ADMIN_TOKEN`
    /// differs from this edge's `CT_EDGE_ADMIN_TOKEN`.
    WrongSecret,
    /// The upstream does not read the frame (an older control plane, or the feature is off there).
    NotUnderstood,
    /// Nothing could be learned (not reachable, reset, silent, a `5xx`): the last answer stands.
    Unknown,
}

/// The front-door hosts that get the frame, and what each one's upstream said last.
pub struct ClientAddrEmit {
    key: [u8; 32],
    hosts: HashSet<String>,
    state: HashMap<SocketAddr, AtomicU8>,
    /// Millisecond clock of the last early probe (see [`Self::suspect`]).
    last_suspect_ms: AtomicU64,
    last_unknown_log_s: AtomicU64,
}

impl ClientAddrEmit {
    /// `targets`: `(front-door host, its upstream)` for each control-plane host. A host is
    /// matched case-insensitively.
    pub fn new(key: [u8; 32], targets: impl IntoIterator<Item = (String, SocketAddr)>) -> Self {
        let mut hosts = HashSet::new();
        let mut state = HashMap::new();
        for (h, a) in targets {
            hosts.insert(h.to_ascii_lowercase());
            state.entry(a).or_insert_with(|| AtomicU8::new(UNKNOWN));
        }
        Self { key, hosts, state, last_suspect_ms: AtomicU64::new(0), last_unknown_log_s: AtomicU64::new(0) }
    }

    /// The frame to write first on the connection to `upstream` for `host`, or `None` when this
    /// host is not a control-plane host or its upstream is not reading frames.
    pub fn frame_for(&self, host: &str, upstream: SocketAddr, client: IpAddr) -> Option<Vec<u8>> {
        if !self.hosts.contains(&host.to_ascii_lowercase()) {
            return None;
        }
        self.is_sending(upstream).then(|| encode_v2(client, &self.key))
    }

    /// Whether `upstream` is currently being sent frames: only after a probe showed it reads
    /// them. Before the first answer (or while it is unreachable) the connection is exactly
    /// what it was without the feature, which is the safe thing to send an upstream of unknown
    /// age.
    pub fn is_sending(&self, upstream: SocketAddr) -> bool {
        self.state.get(&upstream).is_some_and(|s| s.load(Ordering::Relaxed) == SENDING)
    }

    /// Test hook: feed a probe answer without a probe.
    #[cfg(test)]
    pub(crate) fn record_for_test(&self, upstream: SocketAddr, p: Probe) {
        self.record(upstream, p);
    }

    fn record(&self, upstream: SocketAddr, p: Probe) {
        let Some(slot) = self.state.get(&upstream) else { return };
        let (next, say): (u8, Option<&str>) = match p {
            Probe::Unknown => {
                self.note_no_answer(upstream, slot.load(Ordering::Relaxed));
                return;
            }
            Probe::Reads => (SENDING, None),
            Probe::WrongSecret => (
                SUSPENDED,
                Some("the control plane read the frame but did not accept it: CT_EDGE_ADMIN_TOKEN here must equal CT_CP_EDGE_ADMIN_TOKEN (or its PREVIOUS value) there"),
            ),
            Probe::NotUnderstood => (
                SUSPENDED,
                Some("the control plane does not read the frame (older build, rolled back, or CT_CP_CLIENT_ADDR unset there): set it there first"),
            ),
        };
        let prev = slot.swap(next, Ordering::Relaxed);
        match (prev, next) {
            (UNKNOWN, SENDING) => eprintln!("ct-edge: client address toward the control plane: confirmed, the upstream reads the frame"),
            (SUSPENDED, SENDING) => eprintln!("ct-edge: client address toward the control plane: RESUMED, the upstream reads the frame again"),
            (UNKNOWN | SENDING, SUSPENDED) => eprintln!(
                "ct-edge: client address toward the control plane: SUSPENDED, connecting without the frame as before -- {}",
                say.unwrap_or("")
            ),
            _ => {}
        }
    }

    /// No answer to a probe: said at most once a minute, with what is being kept, and without
    /// blaming the control plane's build.
    fn note_no_answer(&self, _upstream: SocketAddr, state: u8) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let last = self.last_unknown_log_s.load(Ordering::Relaxed);
        if (last == 0 || now >= last + 60) && self.last_unknown_log_s.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            eprintln!(
                "ct-edge: client address toward the control plane: no answer to the probe (not reachable, reset, or a 5xx -- a restart looks like this); \
                 keeping the last known state ({}). This says nothing about whether it can read the frame.",
                match state {
                    SENDING => "sending",
                    SUSPENDED => "suspended",
                    _ => "not yet confirmed, not sending",
                }
            );
        }
    }

    /// Probe every upstream once and record the answers.
    pub async fn probe_all(&self) {
        let upstreams: Vec<SocketAddr> = self.state.keys().copied().collect();
        for u in upstreams {
            let p = probe(u, &self.key).await;
            self.record(u, p);
        }
    }

    /// An upstream that was sent a frame answered the first request with a 400, or closed
    /// without answering: that is what a control plane rolled back to a build that cannot read the
    /// frame does. Probe it now instead of at the next [`PROBE_EVERY`], so the 400s end after the
    /// first one (or the few in flight) rather than after up to ten seconds. At most one early
    /// probe a second, so a client that earns its own 400s cannot turn this into load; a probe
    /// that finds the upstream reading frames changes nothing.
    pub fn suspect(self: &Arc<Self>, upstream: SocketAddr) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let last = self.last_suspect_ms.load(Ordering::Relaxed);
        if now < last + 1000 || self.last_suspect_ms.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_err() {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let p = probe(upstream, &me.key).await;
            me.record(upstream, p);
        });
    }

    /// Probe now, then every [`PROBE_EVERY`], for the life of the process.
    pub fn spawn_probe_loop(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(PROBE_EVERY).await;
                me.probe_all().await;
            }
        });
    }
}

/// Wraps the stream to an upstream that was sent a frame and reports what its first answer was:
/// the first bytes read, or an empty slice when it closed without one (via [`Watch::finish`]).
/// Everything else passes through untouched.
pub struct Watch<S> {
    inner: S,
    on_first: Option<(Arc<ClientAddrEmit>, SocketAddr)>,
}

impl<S> Watch<S> {
    pub fn new(inner: S, emit: Option<(Arc<ClientAddrEmit>, SocketAddr)>) -> Self {
        Self { inner, on_first: emit }
    }

    /// The relay is over: if no answer was ever seen, that is an answer too.
    pub fn finish(&mut self) {
        if let Some((e, a)) = self.on_first.take() {
            e.suspect(a);
        }
    }
}

/// An HTTP answer that says 400: how a control plane that cannot read the frame replies.
fn is_400(first: &[u8]) -> bool {
    first.len() >= 12 && first.starts_with(b"HTTP/1.") && &first[8..12] == b" 400"
}

impl<S: AsyncRead + Unpin> AsyncRead for Watch<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            if let Some((e, a)) = self.on_first.take() {
                if is_400(&buf.filled()[before..]) {
                    e.suspect(a);
                }
            }
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watch<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One probe of `upstream`: a frame for the unspecified address, then the probe request.
pub async fn probe(upstream: SocketAddr, key: &[u8; 32]) -> Probe {
    match tokio::time::timeout(PROBE_TIMEOUT, probe_inner(upstream, key)).await {
        Ok(p) => p,
        Err(_) => Probe::Unknown,
    }
}

async fn probe_inner(upstream: SocketAddr, key: &[u8; 32]) -> Probe {
    let Ok(mut s) = tokio::net::TcpStream::connect(upstream).await else { return Probe::Unknown };
    let mut out = encode_v2(IpAddr::V4(Ipv4Addr::UNSPECIFIED), key);
    out.extend_from_slice(format!("GET {PROBE_PATH} HTTP/1.1\r\nHost: probe.invalid\r\nConnection: close\r\n\r\n").as_bytes());
    if s.write_all(&out).await.is_err() {
        return Probe::Unknown;
    }
    let mut resp = Vec::new();
    // Bounded: a probe answer is a status line, a few headers and `seen=<addr>`.
    let mut limited = (&mut s).take(4096);
    let _ = limited.read_to_end(&mut resp).await;
    judge(&resp)
}

/// Read a probe answer. Public for the tests of the other side of the wire.
///
/// Only an answer counts as one. What does not answer (nothing at all, a reset, something that is
/// not HTTP, a `5xx`/`429` from a process that is starting or overloaded) says nothing about
/// whether the upstream can read the frame -- a control plane restarting under load looks exactly
/// like that -- so it is [`Probe::Unknown`] and the last known state stands. An upstream that
/// answers `400`/`404`, or `200` without the address, answers and does not understand.
pub fn judge(resp: &[u8]) -> Probe {
    let text = String::from_utf8_lossy(resp);
    let Some(status) = text.strip_prefix("HTTP/1.").and_then(|r| r.get(2..5)) else {
        return Probe::Unknown;
    };
    match status {
        "200" => {}
        "400" | "404" | "405" => return Probe::NotUnderstood,
        _ => return Probe::Unknown,
    }
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
    let seen = body.lines().find_map(|l| l.trim().strip_prefix("seen=")).map(str::trim);
    match seen {
        Some("0.0.0.0") => Probe::Reads,
        Some(_) => Probe::WrongSecret,
        None => Probe::NotUnderstood,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [5; 32];

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn setup_states() {
        assert!(matches!(setup(None, Some(KEY)), Setup::Off { .. }));
        assert!(matches!(setup(Some("off"), Some(KEY)), Setup::Off { .. }));
        assert_eq!(setup(Some("proxy-v2"), Some(KEY)), Setup::On { key: ct_common::client_addr::frame_key(&KEY) });
        assert_eq!(setup(Some(" 1 "), Some(KEY)), Setup::On { key: ct_common::client_addr::frame_key(&KEY) });
        let Setup::Off { why } = setup(Some("proxy-v2"), None) else { panic!() };
        assert!(why.contains("CT_EDGE_ADMIN_TOKEN"), "{why}");
        let Setup::Off { why } = setup(Some("yes"), Some(KEY)) else { panic!() };
        assert!(why.contains("yes"), "{why}");
    }

    #[test]
    fn the_frame_goes_to_control_plane_hosts_only() {
        let cp = addr("10.0.0.2:8090");
        let e = ClientAddrEmit::new(KEY, [("Portal.Example".to_string(), cp), ("admin.example".to_string(), cp)]);
        e.record_for_test(cp, Probe::Reads);
        let client: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(e.frame_for("portal.example", cp, client).is_some());
        assert!(e.frame_for("ADMIN.example", cp, client).is_some());
        // The IdP, the MASQUE proxy, a tunnel origin's host name: not configured, no frame.
        for other in ["auth.example", "masque.example", "customer.example", ""] {
            assert!(e.frame_for(other, cp, client).is_none(), "{other}");
        }
        // And a control-plane host name toward some other upstream address is not ours either.
        assert!(e.frame_for("portal.example", addr("10.0.0.9:8090"), client).is_none());
    }

    #[test]
    fn a_probe_that_fails_stops_the_frames_and_one_that_passes_resumes_them() {
        let cp = addr("10.0.0.2:8090");
        let e = ClientAddrEmit::new(KEY, [("portal.example".to_string(), cp)]);
        let c: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(e.frame_for("portal.example", cp, c).is_none(), "before the first answer: not sent");
        e.record(cp, Probe::Unknown);
        assert!(e.frame_for("portal.example", cp, c).is_none(), "unreachable at the start: not sent");
        e.record(cp, Probe::Reads);
        assert!(e.frame_for("portal.example", cp, c).is_some());
        e.record(cp, Probe::NotUnderstood);
        assert!(e.frame_for("portal.example", cp, c).is_none());
        e.record(cp, Probe::Unknown);
        assert!(e.frame_for("portal.example", cp, c).is_none(), "no information keeps the last answer");
        e.record(cp, Probe::Reads);
        assert!(e.frame_for("portal.example", cp, c).is_some());
        e.record(cp, Probe::WrongSecret);
        assert!(e.frame_for("portal.example", cp, c).is_none());
    }

    #[test]
    fn judging_answers() {
        let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 14\r\n\r\nseen=0.0.0.0\n";
        assert_eq!(judge(ok), Probe::Reads);
        assert_eq!(judge(b"HTTP/1.1 200 OK\r\n\r\nseen=198.51.100.1\n"), Probe::WrongSecret);
        assert_eq!(judge(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n"), Probe::NotUnderstood);
        assert_eq!(judge(b"HTTP/1.1 404 Not Found\r\n\r\n"), Probe::NotUnderstood);
        // No answer is no information: a restart, a reset, a process that is overloaded.
        assert_eq!(judge(b""), Probe::Unknown);
        assert_eq!(judge(b"\x16\x03\x01garbage"), Probe::Unknown);
        assert_eq!(judge(b"HTTP/1.1 503 Service Unavailable\r\n\r\n"), Probe::Unknown);
        assert_eq!(judge(b"HTTP/1.1 429 Too Many Requests\r\n\r\n"), Probe::Unknown);
        assert_eq!(judge(b"HTTP/1.1 200 OK\r\n\r\nhello"), Probe::NotUnderstood);
    }

    /// A control plane in a test: reads the frame the way the real one does, answers the probe.
    async fn fake_cp(key: Option<[u8; 32]>, reads_frames: bool) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, peer)) = l.accept().await else { return };
                tokio::spawn(async move {
                    let mut head = [0u8; 16];
                    if s.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    if !reads_frames {
                        let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n").await;
                        return;
                    }
                    let hdr = ct_common::client_addr::parse_header(&head).unwrap();
                    let mut body = vec![0u8; hdr.body_len];
                    s.read_exact(&mut body).await.unwrap();
                    let seen = match ct_common::client_addr::verify_body(&hdr, &body, &[key.unwrap_or([0; 32])]) {
                        Ok(ip) => ip,
                        Err(_) => peer.ip(),
                    };
                    let mut req = vec![0u8; 256];
                    let _ = s.read(&mut req).await;
                    let b = format!("seen={seen}\n");
                    let _ = s
                        .write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{b}", b.len()).as_bytes())
                        .await;
                });
            }
        });
        a
    }

    #[tokio::test]
    async fn probing_real_sockets() {
        // Reads the frame, same secret.
        let a = fake_cp(Some(KEY), true).await;
        assert_eq!(probe(a, &KEY).await, Probe::Reads);
        // Reads it, another secret: answers, but not with the address in the frame.
        let a = fake_cp(Some([6; 32]), true).await;
        assert_eq!(probe(a, &KEY).await, Probe::WrongSecret);
        // Does not read frames (the old control plane answers a protocol error).
        let a = fake_cp(None, false).await;
        assert_eq!(probe(a, &KEY).await, Probe::NotUnderstood);
        // Closes without a word (what a control plane restarting under load does): no information.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                drop(s);
            }
        });
        assert_eq!(probe(a, &KEY).await, Probe::Unknown);
        // Nothing listening: no information.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        drop(l);
        assert_eq!(probe(a, &KEY).await, Probe::Unknown);
    }

    #[tokio::test]
    async fn probe_all_drives_the_state() {
        let a = fake_cp(None, false).await;
        let e = ClientAddrEmit::new(KEY, [("portal.example".to_string(), a)]);
        e.probe_all().await;
        assert!(!e.is_sending(a));
        let b = fake_cp(Some(KEY), true).await;
        let e = ClientAddrEmit::new(KEY, [("portal.example".to_string(), b)]);
        e.probe_all().await;
        assert!(e.is_sending(b));
    }

    // ---- against the real control plane's two serving modes ------------------------------

    async fn real_cp(on_with: Option<[u8; 32]>) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        let app = ct_control_plane::client_addr::probe_router();
        match on_with {
            Some(k) => {
                tokio::spawn(ct_control_plane::client_addr::serve(l, app, vec![k], std::future::pending()));
            }
            None => {
                // How a control plane serves with the feature off: axum::serve, as before.
                tokio::spawn(async move {
                    axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await
                });
            }
        }
        a
    }

    /// A request over a framed connection to `up`, through a [`Watch`] armed on `e`.
    async fn framed_request(e: &Arc<ClientAddrEmit>, up: SocketAddr) {
        let mut s = Watch::new(tokio::net::TcpStream::connect(up).await.unwrap(), Some((e.clone(), up)));
        let mut out = e.frame_for("portal.example", up, "203.0.113.9".parse().unwrap()).unwrap();
        out.extend_from_slice(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        s.write_all(&out).await.unwrap();
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got).await;
        s.finish();
    }

    async fn settle(e: &ClientAddrEmit, up: SocketAddr, sending: bool) -> bool {
        for _ in 0..100 {
            if e.is_sending(up) == sending {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn the_first_400_after_a_frame_withdraws_the_state_without_waiting_for_the_next_probe() {
        // A control plane rolled back under a running edge: it answers the frame with a 400.
        let up = real_cp(None).await;
        let e = Arc::new(ClientAddrEmit::new(KEY, [("portal.example".to_string(), up)]));
        e.record(up, Probe::Reads);
        assert!(e.is_sending(up));
        framed_request(&e, up).await;
        assert!(settle(&e, up, false).await, "the edge stopped sending after the first 400");
    }

    #[tokio::test]
    async fn an_upstream_that_closes_without_answering_keeps_its_state() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                drop(s);
            }
        });
        let e = Arc::new(ClientAddrEmit::new(KEY, [("portal.example".to_string(), up)]));
        e.record(up, Probe::Reads);
        framed_request(&e, up).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(e.is_sending(up), "a restart under load (reset, close) is not a reason to stop sending");
    }

    #[tokio::test]
    async fn a_suspended_upstream_that_then_goes_silent_stays_suspended() {
        let up = real_cp(None).await;
        let e = Arc::new(ClientAddrEmit::new(KEY, [("portal.example".to_string(), up)]));
        e.record(up, Probe::NotUnderstood);
        e.record(up, Probe::Unknown);
        assert!(!e.is_sending(up));
    }

    #[tokio::test]
    async fn an_answer_that_is_not_a_400_changes_nothing() {
        let up = real_cp(Some(KEY)).await;
        let e = Arc::new(ClientAddrEmit::new(KEY, [("portal.example".to_string(), up)]));
        e.record(up, Probe::Reads);
        framed_request(&e, up).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(e.is_sending(up), "a control plane that reads the frame keeps being sent it");
        // And what looks like a 400 from a control plane that reads it is only a reason to ask.
        assert!(is_400(b"HTTP/1.1 400 Bad Request\r\n"));
        assert!(!is_400(b"HTTP/1.1 200 OK\r\n"));
    }

    #[tokio::test]
    async fn the_probe_against_the_real_control_plane_in_each_state() {
        // On, same secret: reads. On, another secret: answers, not with the address.
        assert_eq!(probe(real_cp(Some(KEY)).await, &KEY).await, Probe::Reads);
        assert_eq!(probe(real_cp(Some([6; 32])).await, &KEY).await, Probe::WrongSecret);
        // Off (or an older build, which serves the same way): a protocol error.
        assert_eq!(probe(real_cp(None).await, &KEY).await, Probe::NotUnderstood);
    }

    #[tokio::test]
    async fn the_edge_suspends_and_resumes_against_a_control_plane_that_changes_under_it() {
        let a = real_cp(None).await;
        let e = ClientAddrEmit::new(KEY, [("portal.example".to_string(), a)]);
        e.probe_all().await;
        assert!(!e.is_sending(a), "an upstream that cannot read the frame gets none");
        assert!(e.frame_for("portal.example", a, "203.0.113.9".parse().unwrap()).is_none());
    }
}
