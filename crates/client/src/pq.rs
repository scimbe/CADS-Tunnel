//! `ct-e2e/1` for the forward tunnel (profile `mesh-pq`, cargo feature `ct-wrap`).
//!
//! The classic forward tunnel ([`crate::transport::client_forward`]) runs `Noise_IK` between
//! this client and the Origin. With `CT_CLIENT_E2E=pq-required` (or `pq-prefer`) it runs the
//! hybrid suite `ct-e2e/1` instead: X25519 **and** ML-KEM-768 towards the Origin's two pinned
//! static keys. Everything in front of the handshake -- the QUIC connection to the Edge, the
//! `C` marker, the proof of work -- is the classic exchange, byte for byte, so the Edge needs
//! no change and cannot tell the two apart before the first handshake frame.
//!
//! Configuration (all read once at startup):
//!
//! | variable | meaning |
//! |---|---|
//! | `CT_CLIENT_E2E` | `classic` (default), `pq-accept`, `pq-prefer`, `pq-required`; see [`crate::e2e_mode`] |
//! | `CT_CLIENT_PQ_ORIGIN` | file with the Origin's descriptor `ct-mesh-pq-peer:v1:...`; its Noise key must be the capability's Origin Identity |
//! | `CT_CLIENT_PQ_KEY` | optional: file with this client's key `ct-mesh-pq-key:v1:...` for an Origin that pins its clients; without it the client uses fresh keys per run, as the classic client does |
//!
//! There is no fallback: a client configured for `ct-e2e/1` never sends a classic message 1.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ct_common::ctwrap::mesh::{self, MeshPqPeer, TunnelClientKey};
use ct_common::noise::noise_pump;
use ct_common::pow::Challenge;
use ct_common::{Capability, RoutingToken};
use quinn::Connection;
use rustls::pki_types::CertificateDer;
use tokio::io::{join, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::transport::{build_request_blocking, client_forward_conn, tunnel_timeout_error};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// What a client needs to open `ct-e2e/1` tunnels to one Origin.
#[derive(Debug)]
pub struct ClientPq {
    /// The Origin's two pinned static keys.
    pub origin: MeshPqPeer,
    /// This client's two static keys.
    pub key: TunnelClientKey,
    /// Whether the keys come from a key file (and stay the same across runs).
    pub persistent: bool,
}

impl ClientPq {
    /// Fresh keys for this run and the Origin `origin`.
    pub fn ephemeral(origin: MeshPqPeer) -> Self {
        Self { origin, key: TunnelClientKey::generate(), persistent: false }
    }

    /// Parse the Origin descriptor text and check it against the capability: the descriptor's
    /// Noise key must be the Origin Identity the capability pins.
    pub fn origin_for(cap: &Capability, descriptor: &str) -> Result<MeshPqPeer, String> {
        let origin = MeshPqPeer::decode(descriptor.trim()).map_err(|e| e.to_string())?;
        if origin.noise != cap.origin.0 {
            return Err("the Origin descriptor names another Noise key than the capability's Origin Identity; \
                        it belongs to a different Origin"
                .to_string());
        }
        Ok(origin)
    }

    /// Read `CT_CLIENT_PQ_ORIGIN` and, if set, `CT_CLIENT_PQ_KEY`.
    pub fn from_env(cap: &Capability) -> Result<Self, String> {
        let origin_path = std::env::var("CT_CLIENT_PQ_ORIGIN").map_err(|_| {
            "CT_CLIENT_PQ_ORIGIN is required for ct-e2e/1: the file with the Origin's ct-mesh-pq-peer:v1 descriptor"
                .to_string()
        })?;
        let descriptor =
            std::fs::read_to_string(&origin_path).map_err(|e| format!("CT_CLIENT_PQ_ORIGIN {origin_path}: {e}"))?;
        let origin =
            Self::origin_for(cap, &descriptor).map_err(|e| format!("CT_CLIENT_PQ_ORIGIN {origin_path}: {e}"))?;
        match std::env::var("CT_CLIENT_PQ_KEY") {
            Err(_) => Ok(Self::ephemeral(origin)),
            Ok(path) => {
                let key = load_key(&path).map_err(|e| format!("CT_CLIENT_PQ_KEY {e}"))?;
                Ok(Self { origin, key, persistent: true })
            }
        }
    }
}

fn load_key(path: &str) -> Result<TunnelClientKey, String> {
    let mlkem = mesh::read_key_file(Path::new(path)).map_err(|e| e.to_string())?;
    TunnelClientKey::from_mlkem(mlkem).map_err(|e| e.to_string())
}

/// Create a new client key file at `path` (never overwriting one) and return the client's
/// descriptor.
pub fn keygen(path: &str) -> Result<MeshPqPeer, String> {
    let key = TunnelClientKey::generate();
    mesh::write_new_key_file(Path::new(path), &key.mlkem).map_err(|e| e.to_string())?;
    Ok(key.descriptor())
}

/// The descriptor of the client key file at `path`.
pub fn identity(path: &str) -> Result<MeshPqPeer, String> {
    Ok(load_key(path)?.descriptor())
}

/// The tunnel on an already opened stream to the Edge: the classic rendezvous (`C`, proof of
/// work for `token`), then the `ct-e2e/1` handshake with the Origin, then the pump. Setup is
/// bounded by `setup_deadline`; the bridge runs until either side closes.
pub async fn tunnel_stream_on<S, R, P>(
    mut send: S,
    mut recv: R,
    token: &RoutingToken,
    pq: &ClientPq,
    app: P,
    setup_deadline: Duration,
) -> Result<(), BoxError>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
{
    let transport = match tokio::time::timeout(setup_deadline, async {
        send.write_all(b"C").await?;

        let mut chal = [0u8; 17];
        recv.read_exact(&mut chal).await?;
        let challenge = Challenge { nonce: chal[..16].try_into().unwrap(), difficulty: chal[16] };
        let req = build_request_blocking(&challenge, token).await?;
        send.write_all(&req).await?;

        // ct-e2e/1 initiator handshake over the relayed stream. The relayed path carries no
        // classic handshake payload (the Edge checked the token at the rendezvous).
        let established =
            mesh::tunnel_initiate(&mut send, &mut recv, &pq.key.noise_private, &pq.key.mlkem, &pq.origin, &[])
                .await?;
        send.flush().await?;
        Ok::<_, BoxError>(established.transport)
    })
    .await
    {
        Ok(r) => r?,
        Err(_) => return Err(tunnel_timeout_error(setup_deadline)),
    };

    let cipher = join(recv, send);
    noise_pump(transport, cipher, app).await?;
    Ok(())
}

/// [`crate::transport::client_tunnel_stream`] under `ct-e2e/1`.
pub async fn client_tunnel_stream_pq<P>(
    conn: &Connection,
    token: &RoutingToken,
    pq: &ClientPq,
    app: P,
    setup_deadline: Duration,
) -> Result<(), BoxError>
where
    P: AsyncRead + AsyncWrite + Unpin,
{
    // #912: `open_bi()` resolves only once the peer grants stream credit; bound it, and give the
    // setup that follows only what is left of `setup_deadline`.
    let started = std::time::Instant::now();
    let (send, recv) = match tokio::time::timeout(setup_deadline, conn.open_bi()).await {
        Ok(r) => r?,
        Err(_) => return Err(tunnel_timeout_error(setup_deadline)),
    };
    tunnel_stream_on(send, recv, token, pq, app, setup_deadline.saturating_sub(started.elapsed())).await
}

/// [`crate::transport::client_forward`] under `ct-e2e/1`: accept plain TCP connections on
/// `listener` and bridge each to the Origin over its own `ct-e2e/1` session. The local
/// connections share one QUIC connection to the Edge, exactly as in the classic forward.
pub async fn client_forward_pq(
    listener: tokio::net::TcpListener,
    edge_addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
    token: RoutingToken,
    pq: Arc<ClientPq>,
    setup_deadline: Duration,
) -> Result<(), BoxError> {
    let shared_conn: Arc<tokio::sync::Mutex<Option<Connection>>> = Arc::new(tokio::sync::Mutex::new(None));
    loop {
        let (sock, _peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("ct-client: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let edge_cert = edge_cert.clone();
        let token = token.clone();
        let pq = pq.clone();
        let shared_conn = shared_conn.clone();
        tokio::spawn(async move {
            match client_forward_conn(&shared_conn, edge_addr, edge_cert, setup_deadline).await {
                Ok(conn) => {
                    // The connection is shared; it is never closed here (see client_forward).
                    if let Err(e) = client_tunnel_stream_pq(&conn, &token, &pq, sock, setup_deadline).await {
                        eprintln!("ct-client: forwarded connection ended (ct-e2e/1): {e}");
                    }
                }
                Err(e) => eprintln!("ct-client: forward dial failed: {e}"),
            }
        });
    }
}
