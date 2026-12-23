//! The one rustls `CryptoProvider` of every CADS-Tunnel / ct-agent process: aws-lc-rs with the
//! post-quantum hybrid key exchange **X25519MLKEM768** (ML-KEM-768 + X25519, FIPS 203)
//! preferred for every QUIC/TLS 1.3 handshake.
//!
//! Why: the classical key exchanges (X25519, P-256, P-384) fall to Shor's algorithm, and a
//! recording made today can be decrypted once a large quantum computer exists ("harvest now,
//! decrypt later"). The hybrid group stays secure as long as **either** half holds.
//!
//! Transition: by default the classical groups stay allowed after the hybrid one, so a peer
//! that is not yet updated (an older edge, relay or ct-agent) still connects. Setting
//! [`PQ_ONLY_ENV`] (`CT_TLS_PQ_ONLY=1`) removes that fallback: the process then offers and
//! accepts **only** X25519MLKEM768, and a handshake with a classical-only peer fails.
//!
//! Every binary calls [`install_default`] first thing in `main`. That is required, not
//! cosmetic: ct-agent also links libp2p-tls, which compiles rustls's `ring` provider in, and
//! with two providers compiled `rustls::ClientConfig::builder()` has no implicit default.
//! Code that builds a config with an explicit provider takes [`provider`].

use std::sync::{Arc, OnceLock};

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

/// Environment switch: `1`/`true`/`yes`/`on` (any case) = post-quantum hybrid key exchange
/// only, no classical fallback. Unset or anything else = hybrid preferred, classical allowed.
pub const PQ_ONLY_ENV: &str = "CT_TLS_PQ_ONLY";

/// Key-exchange groups, in preference order.
pub fn kx_groups(pq_only: bool) -> Vec<&'static dyn SupportedKxGroup> {
    if pq_only {
        vec![kx_group::X25519MLKEM768]
    } else {
        vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]
    }
}

/// The aws-lc-rs provider with the key-exchange policy of [`kx_groups`].
pub fn provider_with(pq_only: bool) -> CryptoProvider {
    CryptoProvider { kx_groups: kx_groups(pq_only), ..aws_lc_rs::default_provider() }
}

/// Parse the value of [`PQ_ONLY_ENV`].
pub fn parse_pq_only(value: Option<&str>) -> bool {
    matches!(value.map(|v| v.trim().to_ascii_lowercase()).as_deref(), Some("1" | "true" | "yes" | "on"))
}

/// Whether this process runs without classical fallback (read once from [`PQ_ONLY_ENV`]).
pub fn pq_only() -> bool {
    static PQ_ONLY: OnceLock<bool> = OnceLock::new();
    *PQ_ONLY.get_or_init(|| parse_pq_only(std::env::var(PQ_ONLY_ENV).ok().as_deref()))
}

/// The process-wide provider (policy from the environment), built once.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| Arc::new(provider_with(pq_only()))).clone()
}

/// Install [`provider`] as the rustls process default. Idempotent. Returns whether the
/// installed default carries this policy (`false` if another provider was installed first —
/// rustls allows one install per process).
pub fn install_default() -> bool {
    let ours = provider();
    let _ = CryptoProvider::install_default((*ours).clone());
    CryptoProvider::get_default().is_some_and(|d| {
        d.kx_groups.len() == ours.kx_groups.len()
            && d.kx_groups.iter().zip(&ours.kx_groups).all(|(a, b)| a.name() == b.name())
    })
}

/// A QUIC server config for `cert_chain`/`key` on [`provider`] -- the drop-in replacement for
/// `quinn::ServerConfig::with_single_cert`, which ignores the process default and picks
/// quinn's compile-time provider (`ring` whenever any crate in the build enables quinn's
/// `rustls-ring`, as libp2p-quic does in ct-agent). Same TLS settings as quinn's own:
/// TLS 1.3 only, `max_early_data_size = u32::MAX`, no client auth.
pub fn quic_server_config(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<quinn::ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    quic_server_config_on(provider(), cert_chain, key, u32::MAX)
}

fn quic_server_config_on(
    provider: Arc<CryptoProvider>,
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    max_early_data_size: u32,
) -> Result<quinn::ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut tls = tls13_server_config_on(provider, cert_chain, key)?;
    tls.max_early_data_size = max_early_data_size;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls)?)))
}

/// The one place a server config for a certificate is built: TLS 1.3 only, no client
/// authentication, on the provider given. QUIC and TCP listeners differ in what they set on
/// top of it, not in how the key exchange is chosen.
fn tls13_server_config_on(
    provider: Arc<CryptoProvider>,
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
}

/// The provider of a hop that **requires** the hybrid key exchange, whatever [`PQ_ONLY_ENV`]
/// says: X25519MLKEM768 and no other group. A config built on it neither offers nor accepts a
/// classical key exchange, so a handshake that completes on it used the hybrid group -- there
/// is no other outcome. Built once.
///
/// For a profile whose promise does not depend on how the process was started (ct-wrap's
/// `legacy-forward`): the environment switch is the operator's transition lever for the
/// existing listeners, this is a property of the profile.
pub fn provider_hybrid_required() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| Arc::new(provider_with(true))).clone()
}

/// The name of the one key-exchange group of [`provider_hybrid_required`], as a status line
/// or a report names it.
pub const HYBRID_REQUIRED_KX: &str = "X25519MLKEM768";

/// [`quic_server_config`] on [`provider_hybrid_required`]: a QUIC listener that completes a
/// handshake only with a peer that offers X25519MLKEM768. No early data is accepted (a
/// listener of a profile that authenticates above TLS has no use for replayable bytes).
pub fn quic_server_config_hybrid_required(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<quinn::ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    quic_server_config_on(provider_hybrid_required(), cert_chain, key, 0)
}

/// A QUIC client config on [`provider_hybrid_required`] whose only trust anchor is `anchor`:
/// TLS 1.3, X25519MLKEM768 or no handshake, no early data, no session kept (every dial is a
/// full handshake with a fresh key exchange). The transport settings are the caller's.
pub fn quic_client_config_hybrid_required(
    anchor: rustls::pki_types::CertificateDer<'static>,
) -> Result<quinn::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(anchor)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider_hybrid_required())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.enable_early_data = false;
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?)))
}

/// Policy line for start-up logs.
/// A TLS server config for a TCP listener on [`provider_hybrid_required`]: TLS 1.3, a
/// handshake only with a client that offers X25519MLKEM768, no client authentication, no
/// early data, and `alpn` as the protocols it speaks. For the browser entrance of ct-wrap
/// (`ct-agent expose --web`): what [`quic_server_config_hybrid_required`] is for its QUIC
/// listener.
pub fn tls_server_config_hybrid_required(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    alpn: &[&[u8]],
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut tls = tls13_server_config_on(provider_hybrid_required(), cert_chain, key)?;
    tls.max_early_data_size = 0;
    tls.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(tls)
}

pub fn describe() -> String {
    let names: Vec<String> = provider().kx_groups.iter().map(|g| format!("{:?}", g.name())).collect();
    format!(
        "TLS key exchange: {}{}",
        names.join(", "),
        if pq_only() { " (post-quantum only, CT_TLS_PQ_ONLY)" } else { "" }
    )
}

/// `ClientConfig::builder()` (deprecated: implicit process default) on [`provider`], with the
/// safe default protocol versions -- the same versions and groups, named explicitly.
///
/// `with_*protocol_versions` fails only when the provider has no cipher suite for a version
/// asked for; this one is aws-lc-rs with `tls12` on, so it has suites for TLS 1.2 and 1.3.
#[allow(clippy::expect_used)]
pub fn client_builder() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs has suites for the default protocol versions")
}

/// `ServerConfig::builder()` (deprecated) on [`provider`], safe default protocol versions.
#[allow(clippy::expect_used)]
pub fn server_builder() -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier> {
    rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs has suites for the default protocol versions")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn hybrid_first_with_fallback_by_default() {
        let names: Vec<_> = provider_with(false).kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names[0], NamedGroup::X25519MLKEM768);
        assert!(names.contains(&NamedGroup::X25519));
    }

    #[test]
    fn the_builders_use_the_process_provider() {
        let want: Vec<_> = provider().kx_groups.iter().map(|g| g.name()).collect();
        let c = client_builder().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth();
        let got: Vec<_> = c.crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(got, want);
        assert_eq!(got[0], NamedGroup::X25519MLKEM768);
        let _ = server_builder();
    }

    #[test]
    fn pq_only_has_no_classical_group() {
        let names: Vec<_> = provider_with(true).kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, vec![NamedGroup::X25519MLKEM768]);
    }

    /// The classical-only peer of the transition: what an un-updated edge/agent offers.
    fn classical() -> CryptoProvider {
        CryptoProvider { kx_groups: vec![kx_group::X25519, kx_group::SECP256R1], ..aws_lc_rs::default_provider() }
    }

    /// Run a TLS 1.3 handshake in memory; the negotiated group, or the first error.
    fn handshake(client: CryptoProvider, server: CryptoProvider) -> Result<NamedGroup, rustls::Error> {
        handshake_with(client, &[&rustls::version::TLS13], |cert, key| {
            rustls::ServerConfig::builder_with_provider(Arc::new(server))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
        })
    }

    /// The same against a server config the caller builds for the test's certificate; the
    /// client speaks `versions`.
    fn handshake_with(
        client: CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
        server: impl FnOnce(rustls::pki_types::CertificateDer<'static>, rustls::pki_types::PrivateKeyDer<'static>) -> Result<rustls::ServerConfig, rustls::Error>,
    ) -> Result<NamedGroup, rustls::Error> {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
        let cert = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
        let scfg = server(cert.clone(), key)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).expect("root");
        let ccfg = rustls::ClientConfig::builder_with_provider(Arc::new(client))
            .with_protocol_versions(versions)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut c = rustls::ClientConnection::new(Arc::new(ccfg), ServerName::try_from("localhost").unwrap())?;
        let mut s = rustls::ServerConnection::new(Arc::new(scfg))?;
        for _ in 0..10 {
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                s.read_tls(&mut buf.as_slice()).unwrap();
                s.process_new_packets()?;
            }
            let mut buf = Vec::new();
            s.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                c.read_tls(&mut buf.as_slice()).unwrap();
                c.process_new_packets()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(c.negotiated_key_exchange_group().expect("group").name());
            }
        }
        panic!("handshake did not finish");
    }

    #[test]
    fn a_tcp_listener_that_requires_the_hybrid_group_completes_on_it_or_not_at_all() {
        let listener = |cert: rustls::pki_types::CertificateDer<'static>, key: rustls::pki_types::PrivateKeyDer<'static>| {
            tls_server_config_hybrid_required(vec![cert], key, &[b"http/1.1"]).map_err(|e| rustls::Error::General(e.to_string()))
        };
        let tls13: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        // A browser of today offers the hybrid group next to the classical ones.
        assert_eq!(handshake_with(provider_with(false), tls13, listener).unwrap(), NamedGroup::X25519MLKEM768);
        assert_eq!(handshake_with(provider_with(true), tls13, listener).unwrap(), NamedGroup::X25519MLKEM768);
        // A client without it gets no session: there is no classical fallback to complete on.
        assert!(handshake_with(classical(), tls13, listener).is_err());
        // Nor does a TLS 1.2 client, whatever groups it has.
        assert!(handshake_with(provider_with(false), &[&rustls::version::TLS12], listener).is_err());
        // What the caller gets is that configuration: its protocols, no early data, and the
        // process switch plays no part in it.
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
        let config = tls_server_config_hybrid_required(vec![certified.cert.der().clone()], key, &[b"http/1.1"]).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(config.max_early_data_size, 0);
        let groups: Vec<_> = config.crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![NamedGroup::X25519MLKEM768]);
    }

    #[test]
    fn updated_peers_negotiate_the_hybrid_group() {
        assert_eq!(handshake(provider_with(false), provider_with(false)).unwrap(), NamedGroup::X25519MLKEM768);
        assert_eq!(handshake(provider_with(true), provider_with(true)).unwrap(), NamedGroup::X25519MLKEM768);
        assert_eq!(handshake(provider_with(false), provider_with(true)).unwrap(), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn fallback_lets_a_classical_peer_in_both_ways() {
        assert_eq!(handshake(classical(), provider_with(false)).unwrap(), NamedGroup::X25519);
        assert_eq!(handshake(provider_with(false), classical()).unwrap(), NamedGroup::X25519);
    }

    #[test]
    fn pq_only_refuses_a_classical_peer_in_both_ways() {
        assert!(handshake(classical(), provider_with(true)).is_err());
        assert!(handshake(provider_with(true), classical()).is_err());
    }

    #[test]
    fn the_hybrid_required_provider_has_one_group_whatever_the_environment_says() {
        let names: Vec<_> = provider_hybrid_required().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, vec![NamedGroup::X25519MLKEM768]);
        assert_eq!(format!("{:?}", names[0]), HYBRID_REQUIRED_KX);
        // Against the transition default (hybrid preferred, classical allowed) it negotiates
        // the hybrid group; against a classical-only peer there is no handshake, either way.
        let required = || (*provider_hybrid_required()).clone();
        assert_eq!(handshake(required(), provider_with(false)).unwrap(), NamedGroup::X25519MLKEM768);
        assert_eq!(handshake(provider_with(false), required()).unwrap(), NamedGroup::X25519MLKEM768);
        assert!(handshake(classical(), required()).is_err());
        assert!(handshake(required(), classical()).is_err());
    }

    #[test]
    fn env_values() {
        for v in ["1", "true", "TRUE", " yes ", "on"] {
            assert!(parse_pq_only(Some(v)), "{v}");
        }
        for v in [None, Some(""), Some("0"), Some("false"), Some("nein")] {
            assert!(!parse_pq_only(v), "{v:?}");
        }
    }
}
