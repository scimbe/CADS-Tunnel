//! Gate G11, parser side: a real ClientHello with the hybrid key share X25519MLKEM768 is
//! about 1.5 kB and no longer fits one TCP segment of a 1280-byte path. The front door reads
//! it from the stream however it is cut, and the SNI and JA4 parsers read the result.
//!
//! The hello is produced by rustls with this build's provider restricted to the hybrid
//! group, not synthesized: what is parsed here is what a ct-agent or a current browser sends.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use super::{peek_alpn, peek_sni, read_client_hello};

const HOST: &str = "legacy.example.test";
/// IANA TLS supported group X25519MLKEM768 (4588).
const X25519MLKEM768: [u8; 2] = [0x11, 0xEC];

fn hybrid_client_hello() -> Vec<u8> {
    let provider = Arc::new(ct_common::tls_provider::provider_with(true));
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut conn = rustls::ClientConnection::new(Arc::new(config), HOST.try_into().unwrap()).unwrap();
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    out
}

#[test]
fn g11_the_fixture_is_a_hybrid_hello_larger_than_one_segment() {
    let hello = hybrid_client_hello();
    // 1184 bytes of ML-KEM-768 encapsulation key plus 32 bytes of X25519 in the key share.
    assert!(hello.len() > 1300, "a hybrid hello is larger than a 1280-byte segment, got {}", hello.len());
    assert!(hello.windows(2).any(|w| w == X25519MLKEM768), "the hello names group 4588");
    assert_eq!(peek_sni(&hello).as_deref(), Some(HOST));
    assert_eq!(peek_alpn(&hello), vec!["h2".to_string(), "http/1.1".to_string()]);
    let ja4 = crate::ja4::compute_ja4(&hello).expect("JA4 of a hybrid hello");
    assert!(ja4.starts_with("t13d"), "TLS 1.3 over TCP with SNI: {ja4}");
}

#[tokio::test]
async fn g11_a_hybrid_hello_cut_into_two_segments_anywhere_is_read_whole() {
    let hello = hybrid_client_hello();
    // Inside the record header, right after it, at typical segment sizes, one byte short.
    for cut in [1, 4, 5, 6, 536, 1200, 1228, 1280, hello.len() - 1] {
        let (mut client, mut edge) = tokio::io::duplex(64 * 1024);
        let (first, second) = (hello[..cut].to_vec(), hello[cut..].to_vec());
        let writer = tokio::spawn(async move {
            client.write_all(&first).await.unwrap();
            client.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            client.write_all(&second).await.unwrap();
            client
        });
        let (buffered, sni) = read_client_hello(&mut edge).await.unwrap_or_else(|| panic!("cut at {cut}: the hello was not read"));
        assert_eq!(sni, HOST, "cut at {cut}");
        assert_eq!(buffered, hello, "cut at {cut}: the bytes handed on are the bytes received");
        drop(writer.await.unwrap());
    }
}

#[tokio::test]
async fn g11_a_hybrid_hello_dripped_byte_by_byte_is_read_whole() {
    let hello = hybrid_client_hello();
    let (mut client, mut edge) = tokio::io::duplex(16);
    let bytes = hello.clone();
    let writer = tokio::spawn(async move {
        for b in bytes {
            client.write_all(&[b]).await.unwrap();
        }
        client
    });
    let (buffered, sni) = read_client_hello(&mut edge).await.expect("the hello was read");
    assert_eq!((sni.as_str(), buffered), (HOST, hello));
    drop(writer.await.unwrap());
}

#[tokio::test]
async fn g11_a_hybrid_hello_whose_second_segment_never_arrives_yields_nothing() {
    // A middlebox that discards the rest: the reader ends without a hello (the caller's
    // deadline or the peer's close ends the wait) and no route is taken on half a hello.
    let hello = hybrid_client_hello();
    let (mut client, mut edge) = tokio::io::duplex(64 * 1024);
    client.write_all(&hello[..1200]).await.unwrap();
    drop(client);
    assert!(read_client_hello(&mut edge).await.is_none());
    assert_eq!(peek_sni(&hello[..1200]), None, "a truncated hello names no host");
}
