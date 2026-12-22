//! CADS Tunnel Client tool (M6.1c).
//!
//! Waits for the Edge cert and the Agent's Capability, then either tunnels a
//! single payload (verifying the round-trip) or, when `CT_CLIENT_ITERATIONS>1`,
//! runs the latency bench and prints a labeled `RESULT` CSV row for the sweep.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ct_client::bench::{
    csv_row, run_bench, run_bench_stream, run_bench_throughput, run_bench_udp, summarize,
    throughput_csv_row,
};
use ct_client::config::ClientConfig;
use ct_client::e2e_mode::{parse_client_e2e, ClientE2e};
use ct_client::ladder::{
    connect_via_ladder, filtered_ladder, network_signature, LadderCache, Rung,
};
use ct_client::transport::{
    client_forward, client_tunnel_auto, client_tunnel_noise_tcp_timed, client_tunnel_noise_timed,
    dial_edge_timed, dial_rung, load_cert, new_client_endpoint_for, udp_selftest, EdgeConn,
    DEFAULT_STREAM_SETUP_DEADLINE,
};
use ct_common::noise::generate_static_keypair;
use ct_common::Capability;

/// The transport family label for a landed rung — kept coarse ("quic"/"tcp") so
/// existing smoke greps (`via=quic` / `via=tcp`) still match across the :443 rungs.
fn via_label(rung: Rung) -> &'static str {
    match rung {
        Rung::Quic(_) => "quic",
        Rung::TlsTcp(_) => "tcp",
    }
}

/// The client's real, recognized `CT_CLIENT_MODE` values. `None` (the field being
/// absent) is the documented default (single-tunnel mode) — distinct from an
/// unrecognized *value* being present, which [`parse_client_mode`] rejects outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientMode {
    Udp,
    P2p,
    Forward,
    /// Create a client key file for `ct-e2e/1` (CT_CLIENT_PQ_KEY) and print its descriptor.
    PqKeygen,
    /// Print the descriptor of the client key file (CT_CLIENT_PQ_KEY).
    PqIdentity,
}

/// #489: `CT_CLIENT_MODE` used to be compared against `"udp"`/`"p2p"`/`"forward"` in
/// three separate conditional blocks scattered through `main` — anything else (a typo,
/// a renamed mode) silently fell past all three into the default single-tunnel path,
/// with no error and no warning. `CT_CLIENT_MODE=forwrad` used to bind no listener,
/// raise nothing, do one ordinary tunnel round-trip, and exit 0 — a false pass in an
/// automated smoke test. Parsed once, here, into an explicit `Option<ClientMode>` (unset
/// -> `Ok(None)`, a real mode -> `Ok(Some(_))`, anything else -> a real startup error).
fn parse_client_mode() -> Result<Option<ClientMode>, String> {
    parse_client_mode_value(std::env::var("CT_CLIENT_MODE").ok().as_deref())
}

/// The pure check behind [`parse_client_mode`], split out so it's testable without
/// mutating real process env (which races across parallel test threads in the same
/// binary) — mirrors this codebase's established `is_insecure_cp_url`/pure-helper
/// pattern (`crates/edge/src/edge_mesh_client.rs`).
fn parse_client_mode_value(raw: Option<&str>) -> Result<Option<ClientMode>, String> {
    match raw {
        None => Ok(None),
        Some("udp") => Ok(Some(ClientMode::Udp)),
        Some("p2p") => Ok(Some(ClientMode::P2p)),
        Some("forward") => Ok(Some(ClientMode::Forward)),
        Some("pq-keygen") => Ok(Some(ClientMode::PqKeygen)),
        Some("pq-identity") => Ok(Some(ClientMode::PqIdentity)),
        Some(other) => Err(format!(
            "unrecognized CT_CLIENT_MODE={other:?} -- expected one of \"udp\", \"p2p\", \"forward\", \
             \"pq-keygen\", \"pq-identity\", or unset for the default single-tunnel mode"
        )),
    }
}

/// #977: the client's real, recognized `CT_BENCH_MODE` values, hardened the same
/// way #489 hardened `CT_CLIENT_MODE` -- an unrecognized value used to silently
/// fall through to the one-shot bench via the `_` arm instead of erroring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenchMode {
    Stream,
    Udp,
    Throughput,
}

impl std::fmt::Display for BenchMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            BenchMode::Stream => "stream",
            BenchMode::Udp => "udp",
            BenchMode::Throughput => "throughput",
        })
    }
}

fn parse_bench_mode() -> Result<Option<BenchMode>, String> {
    // The compose files pass `CT_BENCH_MODE: "${BENCH_MODE:-}"`, i.e. an EMPTY string when
    // unset -- that means "default one-shot bench", not an unrecognized value.
    let raw = std::env::var("CT_BENCH_MODE").ok().filter(|s| !s.is_empty());
    parse_bench_mode_value(raw.as_deref())
}

/// The pure check behind [`parse_bench_mode`] -- see [`parse_client_mode_value`]'s
/// own doc for why this is split out.
fn parse_bench_mode_value(raw: Option<&str>) -> Result<Option<BenchMode>, String> {
    match raw {
        None => Ok(None),
        Some("stream") => Ok(Some(BenchMode::Stream)),
        Some("udp") => Ok(Some(BenchMode::Udp)),
        Some("throughput") | Some("bulk") => Ok(Some(BenchMode::Throughput)),
        Some(other) => Err(format!(
            "unrecognized CT_BENCH_MODE={other:?} -- expected one of \"stream\", \"udp\", \"throughput\", \"bulk\", \
             or unset for the default one-shot latency bench"
        )),
    }
}

/// #977: `CT_CLIENT_ITERATIONS` used to parse-or-default-to-1 silently -- an
/// unparsable value (e.g. a typo) ran a single ordinary tunnel round-trip and
/// exited 0 instead of erroring, the same false-pass class #489 removed for
/// `CT_CLIENT_MODE`. Unset still defaults to 1; a value that's SET but doesn't
/// parse as a positive integer is now a real startup error.
fn parse_iterations_value(raw: Option<&str>) -> Result<usize, String> {
    match raw {
        None => Ok(1),
        Some(s) => s
            .parse::<usize>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("invalid CT_CLIENT_ITERATIONS={s:?} -- expected a positive integer")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bench_mode_value_accepts_every_real_mode_and_unset_977() {
        assert_eq!(parse_bench_mode_value(None), Ok(None));
        assert_eq!(parse_bench_mode_value(Some("stream")), Ok(Some(BenchMode::Stream)));
        assert_eq!(parse_bench_mode_value(Some("udp")), Ok(Some(BenchMode::Udp)));
        assert_eq!(parse_bench_mode_value(Some("throughput")), Ok(Some(BenchMode::Throughput)));
        assert_eq!(parse_bench_mode_value(Some("bulk")), Ok(Some(BenchMode::Throughput)));
    }

    #[test]
    fn parse_bench_mode_value_rejects_an_unrecognized_value_instead_of_silently_defaulting_977() {
        let err = parse_bench_mode_value(Some("streem")).unwrap_err();
        assert!(err.contains("streem"), "the error names the actual bad value");
        // An empty string is handled by parse_bench_mode() (compose passes "" when unset),
        // so the pure parser still treats it as unrecognized.
        assert!(parse_bench_mode_value(Some("")).is_err());
        assert!(parse_bench_mode_value(Some("STREAM")).is_err(), "case-sensitive, not a silently-accepted alias");
    }

    #[test]
    fn parse_iterations_value_accepts_unset_and_positive_integers_977() {
        assert_eq!(parse_iterations_value(None), Ok(1), "unset -> default of 1");
        assert_eq!(parse_iterations_value(Some("1")), Ok(1));
        assert_eq!(parse_iterations_value(Some("30")), Ok(30));
    }

    #[test]
    fn parse_iterations_value_rejects_unparsable_or_zero_instead_of_silently_defaulting_977() {
        // #977: the issue's own reproduction -- an unparsable value used to
        // silently become 1 (skipping bench mode entirely) instead of erroring.
        let err = parse_iterations_value(Some("thirty")).unwrap_err();
        assert!(err.contains("thirty"), "the error names the actual bad value");
        assert!(parse_iterations_value(Some("-1")).is_err());
        assert!(parse_iterations_value(Some("0")).is_err(), "zero iterations is not a meaningful request");
        assert!(parse_iterations_value(Some("")).is_err());
    }

    #[test]
    fn parse_client_mode_value_accepts_every_real_mode_and_unset_489() {
        assert_eq!(parse_client_mode_value(None), Ok(None), "unset -> default single-tunnel mode");
        assert_eq!(parse_client_mode_value(Some("udp")), Ok(Some(ClientMode::Udp)));
        assert_eq!(parse_client_mode_value(Some("p2p")), Ok(Some(ClientMode::P2p)));
        assert_eq!(parse_client_mode_value(Some("forward")), Ok(Some(ClientMode::Forward)));
        assert_eq!(parse_client_mode_value(Some("pq-keygen")), Ok(Some(ClientMode::PqKeygen)));
        assert_eq!(parse_client_mode_value(Some("pq-identity")), Ok(Some(ClientMode::PqIdentity)));
    }

    #[test]
    fn parse_client_mode_value_rejects_an_unrecognized_value_instead_of_silently_defaulting_489() {
        // #489: the issue's own reproduction -- a typo that used to silently fall through
        // to the default single-tunnel mode with no error and no warning.
        let err = parse_client_mode_value(Some("forwrad")).unwrap_err();
        assert!(err.contains("forwrad"), "the error names the actual bad value, not just \"invalid\"");

        assert!(parse_client_mode_value(Some("")).is_err(), "empty string is not the same as unset");
        assert!(parse_client_mode_value(Some("UDP")).is_err(), "case-sensitive -- not a silently-accepted alias");
        assert!(
            parse_client_mode_value(Some("single")).is_err(),
            "naming the default explicitly is still an error, not a no-op"
        );
    }
}

/// `CT_CLIENT_MODE=pq-keygen` / `pq-identity`: create the client key file named by
/// CT_CLIENT_PQ_KEY, or read it, and print what an Origin that pins its clients needs.
#[cfg(feature = "ct-wrap")]
fn pq_key_mode(generate: bool) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let path = std::env::var("CT_CLIENT_PQ_KEY").map_err(|_| "CT_CLIENT_PQ_KEY is required: the client key file")?;
    let descriptor =
        if generate { ct_client::pq::keygen(&path)? } else { ct_client::pq::identity(&path)? };
    println!("{}", descriptor.encode());
    eprintln!("ct-client: client key fingerprint {}", descriptor.fingerprint_display());
    Ok(())
}

#[cfg(not(feature = "ct-wrap"))]
fn pq_key_mode(_generate: bool) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err("this ct-client was built without the cargo feature \"ct-wrap\"".into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Post-quantum hybrid TLS key exchange for every rustls/quinn config of this process
    // (CT_TLS_PQ_ONLY=1 drops the classical fallback); see ct_common::tls_provider.
    ct_common::tls_provider::install_default();
    eprintln!("ct-client: {}", ct_common::tls_provider::describe());
    // #489: validated once, up front -- an unrecognized value is a real startup error,
    // not a silent fall-through to the default mode.
    let client_mode = parse_client_mode()?;
    // #905: a boolean flag, not "is the variable set" (CT_CLIENT_FORCE_TCP=0 used to force TCP).
    let force_tcp = ct_client::envflag::env_flag("CT_CLIENT_FORCE_TCP")?;
    // Which end-to-end suite the tunnel opens with (profile mesh-pq). Validated up front as
    // well: a mistyped value must never end in a classic tunnel.
    let e2e = parse_client_e2e()?;
    if let Some(mode @ (ClientMode::PqKeygen | ClientMode::PqIdentity)) = client_mode {
        return pq_key_mode(mode == ClientMode::PqKeygen);
    }
    if e2e == ClientE2e::CtE2e1 && client_mode != Some(ClientMode::Forward) {
        return Err("CT_CLIENT_E2E asks for ct-e2e/1, which this client runs in CT_CLIENT_MODE=forward only; \
                    it will not open a classic tunnel instead"
            .into());
    }
    // #977: same hardening for the neighbouring bench knobs -- an unrecognized
    // CT_BENCH_MODE or an unparsable CT_CLIENT_ITERATIONS is now a real startup
    // error instead of silently running a different mode than requested.
    let bench_mode = parse_bench_mode()?;
    let config = ClientConfig::from_env();
    let payload = std::env::var("CT_CLIENT_PAYLOAD").unwrap_or_else(|_| "hello-tunnel".to_string());
    let iterations = parse_iterations_value(std::env::var("CT_CLIENT_ITERATIONS").ok().as_deref())?;
    // #977: CT_BENCH_MODE=stream/udp with iterations of 1 used to silently run the
    // default single-tunnel path instead of the requested bench (the `if
    // iterations > 1` gate below never ran). Throughput mode is exempt -- it
    // already treats iterations=1 as a meaningful "one transfer" request (its own
    // check runs before the iterations>1 gate and uses `iterations.max(1)`).
    if matches!(bench_mode, Some(BenchMode::Stream) | Some(BenchMode::Udp)) && iterations <= 1 {
        return Err(format!(
            "CT_BENCH_MODE={} requires CT_CLIENT_ITERATIONS > 1 (got {iterations}) -- otherwise this \
             would silently run the default single-tunnel path instead of the requested bench",
            bench_mode.expect("matches! above guarantees Some")
        )
        .into());
    }

    // Wait for the Edge cert. Cross-host, fetch the published root once with
    // `curl http://<cp>:8090/pki/ca -o edge-cert.der` (#11) and point
    // CT_CLIENT_EDGE_CERT at it; the lean client stays HTTP-client-free.
    let edge_cert_wait_secs = std::env::var("CT_CLIENT_EDGE_CERT_WAIT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30);
    let edge_cert_deadline = Instant::now() + Duration::from_secs(edge_cert_wait_secs);
    let edge_cert = loop {
        match load_cert(&config.edge_cert_file) {
            Ok(cert) => break cert,
            Err(_) => {
                if Instant::now() >= edge_cert_deadline {
                    return Err(format!(
                        "ct-client: edge cert not available within {edge_cert_wait_secs}s at {}",
                        config.edge_cert_file
                    )
                    .into());
                }
                eprintln!("ct-client: waiting for edge cert ...");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    };

    // Wait for the Agent's Capability.
    let cap_wait_secs = std::env::var("CT_CLIENT_CAPABILITY_WAIT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(60);
    let cap_deadline = Instant::now() + Duration::from_secs(cap_wait_secs);
    let cap = loop {
        match std::fs::read(&config.capability_file)
            .ok()
            .and_then(|b| Capability::decode(&b).ok())
        {
            Some(cap) => break cap,
            None => {
                if Instant::now() >= cap_deadline {
                    return Err(format!(
                        "ct-client: capability not available within {cap_wait_secs}s at {}",
                        config.capability_file
                    )
                    .into());
                }
                eprintln!("ct-client: waiting for capability ...");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    };

    let edge_addr: SocketAddr = cap.edge_addr.parse()?;

    // Overall deadline for a tunnel operation once the edge connection is up, so the client
    // never hangs when the edge accepts the connection but cannot relay (issue #2 — e.g. no
    // agent registered for the token). Configurable via CT_CLIENT_TUNNEL_TIMEOUT_SECS (default
    // 10s). #914/#942: the udp self-test and every bench iteration use it as well.
    let tunnel_timeout = Duration::from_secs(
        std::env::var("CT_CLIENT_TUNNEL_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10),
    );

    // The Client's ephemeral Noise static key (its static key is not pinned by
    // the Origin in Noise_IK, so a fresh one per run is fine).
    let client_kp = generate_static_keypair();

    // UDP mode: send one datagram through the tunnel to a UDP Origin and verify
    // the echo (the Agent must run with CT_AGENT_ORIGIN_PROTO=udp).
    if client_mode == Some(ClientMode::Udp) {
        // #284: udp mode also dials the Edge directly, bypassing dial_rung's
        // per-rung timeout -- a blackholed/stalled Edge IP hung this forever.
        let conn = dial_edge_timed(edge_addr, edge_cert, Duration::from_secs(3)).await?;
        let echo = udp_selftest(
            &conn,
            &cap.token,
            &cap,
            &client_kp.private,
            payload.as_bytes(),
            tunnel_timeout,
        )
        .await?;
        println!(
            "ct-client: udp sent {:?}, received {:?}",
            payload,
            String::from_utf8_lossy(&echo)
        );
        return if echo == payload.as_bytes() {
            eprintln!("ct-client: UDP tunnel round-trip OK");
            Ok(())
        } else {
            Err("udp echo mismatch".into())
        };
    }

    // P2P mode: auto-discover the Agent's direct endpoint and use the direct
    // path, falling back to the Edge relay. Retries briefly to win the startup
    // race where the Agent hasn't advertised its listener yet.
    if client_mode == Some(ClientMode::P2p) {
        let mut result = (false, Vec::new());
        for attempt in 0..5u32 {
            // #284: p2p mode dials the Edge directly, bypassing dial_rung's
            // per-rung timeout (the Ladder machinery is forward-mode-only) --
            // a blackholed/stalled Edge IP hung this indefinitely and the
            // 5-attempt retry loop below never advanced. Bound it to the same
            // 3s budget the tunnel attempt right below already uses.
            let conn = dial_edge_timed(edge_addr, edge_cert.clone(), Duration::from_secs(3)).await?;
            let (used_direct, resp) = client_tunnel_auto(
                &conn,
                &cap.token,
                &cap,
                &client_kp.private,
                payload.as_bytes(),
                Duration::from_secs(3),
            )
            .await?;
            conn.close(0u32.into(), b"done");
            if resp != payload.as_bytes() {
                return Err("p2p echo mismatch".into());
            }
            result = (used_direct, resp);
            if used_direct || attempt == 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let (used_direct, resp) = result;
        println!(
            "ct-client: p2p sent {:?}, received {:?} (direct={used_direct})",
            payload,
            String::from_utf8_lossy(&resp)
        );
        eprintln!("ct-client: P2P tunnel round-trip OK (direct={used_direct})");
        return Ok(());
    }

    // Forward mode (#22 HW2a): bind a local TCP port and bridge each connection
    // through the tunnel to the Origin, so any TCP/TLS app (curl, a browser) can
    // ride it — e.g. `CT_CLIENT_MODE=forward CT_CLIENT_LISTEN=127.0.0.1:8443`
    // then `curl --cacert origin-ca.pem https://127.0.0.1:8443/`. Runs until
    // stopped. TLS terminates at the Origin; the Edge stays provider-blind.
    if client_mode == Some(ClientMode::Forward) {
        let listen: SocketAddr = std::env::var("CT_CLIENT_LISTEN")
            .map_err(|_| "CT_CLIENT_LISTEN is required for forward mode (e.g. 127.0.0.1:8443)")?
            .parse()
            .map_err(|e| format!("invalid CT_CLIENT_LISTEN: {e}"))?;
        let listener = tokio::net::TcpListener::bind(listen).await?;
        eprintln!(
            "ct-client: forwarding {} -> tunnel -> origin (stop with Ctrl-C)",
            listener.local_addr()?
        );
        eprintln!("ct-client: end-to-end suite {}", e2e.label());
        #[cfg(feature = "ct-wrap")]
        if e2e == ClientE2e::CtE2e1 {
            let pq = ct_client::pq::ClientPq::from_env(&cap)?;
            eprintln!(
                "ct-client: origin key fingerprint {} ({} client keys)",
                pq.origin.fingerprint_display(),
                if pq.persistent { "persistent" } else { "fresh" }
            );
            return ct_client::pq::client_forward_pq(
                listener,
                edge_addr,
                edge_cert,
                cap.token.clone(),
                std::sync::Arc::new(pq),
                DEFAULT_STREAM_SETUP_DEADLINE,
            )
            .await;
        }
        return client_forward(
            listener,
            edge_addr,
            edge_cert,
            cap.token.clone(),
            cap,
            client_kp.private,
            DEFAULT_STREAM_SETUP_DEADLINE,
        )
        .await;
    }

    // Throughput (bulk-transfer) bench mode (#57): move a fixed CT_BENCH_BYTES
    // payload over the streaming tunnel and emit a throughput RESULT row
    // (delay,loss,rate,bytes,secs,mbps,mib_s) — the bandwidth dimension under the
    // netem rate cap (CT_NETEM_RATE), distinct from the latency modes that report
    // RTT. CT_BENCH_BYTES sizes the payload (default 8 MiB); CT_CLIENT_ITERATIONS
    // (>=1) aggregates that many transfers into a sustained-throughput estimate.
    if matches!(bench_mode, Some(BenchMode::Throughput)) {
        let bytes: usize = std::env::var("CT_BENCH_BYTES")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|&b| b > 0)
            .unwrap_or(8 * 1024 * 1024);
        let bulk = vec![0u8; bytes];
        let t = run_bench_throughput(
            edge_addr,
            edge_cert,
            &cap,
            &client_kp.private,
            &bulk,
            iterations.max(1),
            tunnel_timeout,
        )
        .await
        .ok_or("throughput bench produced no successful transfer")?;
        let delay = std::env::var("CT_BENCH_DELAY").unwrap_or_default();
        let loss = std::env::var("CT_BENCH_LOSS").unwrap_or_default();
        let rate = std::env::var("CT_BENCH_RATE").unwrap_or_default();
        println!("RESULT {}", throughput_csv_row(&delay, &loss, &rate, &t));
        eprintln!(
            "ct-client: throughput {} bytes in {:.3}s = {:.3} mbit/s ({:.3} MiB/s)",
            t.bytes, t.secs, t.mbps, t.mib_s
        );
        return Ok(());
    }

    // Bench mode: run N round-trips and emit a labeled CSV row. CT_BENCH_MODE
    // selects the measured path — "stream" for the full-duplex streaming path,
    // otherwise the one-shot path (M16.2b).
    if iterations > 1 {
        let samples = match bench_mode {
            Some(BenchMode::Stream) => {
                run_bench_stream(
                    edge_addr,
                    edge_cert,
                    &cap,
                    &client_kp.private,
                    payload.as_bytes(),
                    iterations,
                    tunnel_timeout,
                )
                .await
            }
            Some(BenchMode::Udp) => {
                run_bench_udp(
                    edge_addr,
                    edge_cert,
                    &cap,
                    &client_kp.private,
                    payload.as_bytes(),
                    iterations,
                    tunnel_timeout,
                )
                .await
            }
            // Throughput already returned above; None is the default one-shot
            // latency bench (M16.2b).
            None | Some(BenchMode::Throughput) => {
                run_bench(
                    edge_addr,
                    edge_cert,
                    &cap,
                    &client_kp.private,
                    payload.as_bytes(),
                    iterations,
                    tunnel_timeout,
                )
                .await
            }
        };
        let summary = summarize(&samples).ok_or("bench produced no samples")?;
        let delay = std::env::var("CT_BENCH_DELAY").unwrap_or_default();
        let loss = std::env::var("CT_BENCH_LOSS").unwrap_or_default();
        let rate = std::env::var("CT_BENCH_RATE").unwrap_or_default();
        println!("RESULT {}", csv_row(&delay, &loss, &rate, &summary, &samples));
        eprintln!(
            "ct-client: bench {}/{} iterations, mean {:.2}ms p95 {:.2}ms",
            summary.n, iterations, summary.mean_ms, summary.p95_ms
        );
        return Ok(());
    }

    // Single-tunnel mode (#31 FD3-c): walk the transport fallback ladder
    // (QUIC:<edge_port> → TLS-TCP:<edge_port> → QUIC:443 → TLS-TCP:443), landing on
    // the first reachable rung and remembering it per network — so a :443-only
    // restrictive network reaches the FD2 front door without re-paying a timeout on
    // every blocked rung. CT_CLIENT_FORCE_TCP keeps only the TLS-TCP rungs.
    // #74: the primary rungs use the port from the capability's edge_addr, so an
    // edge on a non-4433 port (e.g. the self-host stack on :4434) is reachable.
    let edge_port = edge_addr.port();
    let ladder = filtered_ladder(force_tcp, edge_port);
    let netsig = network_signature().await;
    let per_rung = Duration::from_secs(2);
    let edge_ip = edge_addr.ip();
    let mut cache = LadderCache::new();
    let cert_for_dial = edge_cert.clone();
    // #368: one shared QUIC endpoint for every Quic rung this ladder attempt
    // races (#367 can genuinely dial more than one concurrently) instead of
    // each rung binding its own throwaway UDP socket.
    let quic_endpoint = new_client_endpoint_for(edge_addr)?;
    let picked = connect_via_ladder(&mut cache, &netsig, &ladder, |rung| {
        let cert = cert_for_dial.clone();
        let quic_endpoint = &quic_endpoint;
        async move { dial_rung(rung, edge_ip, cert, quic_endpoint, per_rung).await }
    })
    .await
    .ok_or_else(|| format!("ct-client: no edge rung reachable (tried the :{edge_port}/:443 ladder)"))?;
    // Report the transport family ("quic"/"tcp") as before, so existing smoke
    // greps (via=quic / via=tcp) keep working across the new :443 rungs.
    let (response, via) = match picked {
        (rung, EdgeConn::Quic(conn)) => {
            let r = client_tunnel_noise_timed(
                &conn,
                &cap.token,
                &cap,
                &client_kp.private,
                payload.as_bytes(),
                tunnel_timeout,
            )
            .await?;
            (r, via_label(rung))
        }
        (rung, EdgeConn::Tcp(tls)) => {
            let r = client_tunnel_noise_tcp_timed(
                tls,
                &cap.token,
                &cap,
                &client_kp.private,
                payload.as_bytes(),
                tunnel_timeout,
            )
            .await?;
            (r, via_label(rung))
        }
    };
    println!(
        "ct-client: sent {:?}, received {:?} (via={via})",
        payload,
        String::from_utf8_lossy(&response)
    );
    if response == payload.as_bytes() {
        eprintln!("ct-client: tunnel round-trip OK (via={via})");
        Ok(())
    } else {
        Err("tunnel response mismatch".into())
    }
}
