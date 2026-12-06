//! A foreign QUIC peer for the ct-wrap gates (`scripts/ct-wrap-e2e/gates`): what somebody
//! without the product can do against the session listener of `ct-agent expose`.
//!
//! ```text
//! ctwrap_quic_peer <ip:port> [--kx hybrid|classical|default] [--send FILE] [--wait SECS]
//! ```
//!
//! It accepts any certificate (it is not a member and pins nothing), restricts its TLS key
//! exchange to X25519MLKEM768 (`hybrid`), to X25519/P-256/P-384 (`classical`) or leaves the
//! process default, opens the one stream, writes FILE to it and prints what comes back:
//!
//! ```text
//! handshake ok            | handshake failed: <reason>
//! reply <hex>             | reply none
//! ```
//!
//! Exit code 0 if the QUIC handshake completed, 3 if it failed, 2 on usage errors.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn usage() -> ! {
    eprintln!("usage: ctwrap_quic_peer <ip:port> [--kx hybrid|classical|default] [--send FILE] [--wait SECS]");
    std::process::exit(2)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let addr: SocketAddr = args.next().and_then(|a| a.parse().ok()).unwrap_or_else(|| usage());
    let (mut kx, mut send, mut wait) = ("default".to_string(), None, 5u64);
    while let Some(a) = args.next() {
        match (a.as_str(), args.next()) {
            ("--kx", Some(v)) => kx = v,
            ("--send", Some(v)) => send = Some(v),
            ("--wait", Some(v)) => wait = v.parse().unwrap_or_else(|_| usage()),
            _ => usage(),
        }
    }
    let mut provider = aws_lc_rs::default_provider();
    match kx.as_str() {
        "hybrid" => provider.kx_groups = vec![kx_group::X25519MLKEM768],
        "classical" => provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        "default" => provider = (*ct_common::tls_provider::provider()).clone(),
        _ => usage(),
    }
    let provider = Arc::new(provider);
    let tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let config = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("QUIC client config")));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).expect("UDP socket");
    endpoint.set_default_client_config(config);

    let connecting = endpoint.connect(addr, "ct-wrap.invalid").expect("connect");
    let connection = match tokio::time::timeout(Duration::from_secs(10), connecting).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            println!("handshake failed: {e}");
            std::process::exit(3);
        }
        Err(_) => {
            println!("handshake failed: timeout");
            std::process::exit(3);
        }
    };
    println!("handshake ok");
    let mut reply = Vec::new();
    if let Some(path) = send {
        let bytes = std::fs::read(&path).unwrap_or_else(|e| {
            eprintln!("{path}: {e}");
            std::process::exit(2)
        });
        if let Ok((mut tx, mut rx)) = connection.open_bi().await {
            let _ = tx.write_all(&bytes).await;
            let _ = tokio::time::timeout(Duration::from_secs(wait), async {
                let mut buf = [0u8; 4096];
                while let Ok(Some(n)) = rx.read(&mut buf).await {
                    reply.extend_from_slice(&buf[..n]);
                }
            })
            .await;
        }
    }
    if reply.is_empty() {
        println!("reply none");
    } else {
        println!("reply {}", ct_common::hex::encode(&reply));
    }
    connection.close(0u32.into(), b"");
    endpoint.wait_idle().await;
}
