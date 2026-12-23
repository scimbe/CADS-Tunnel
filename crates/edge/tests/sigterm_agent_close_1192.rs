//! #1192: a real `ct-edge` process, a real SIGTERM. A connected (idle) agent must see the
//! QUIC application close code 4001 ("edge restarting") promptly, and the process must
//! exit on its own well within the drain deadline.
//!
//! An integration test (its own process) because it spawns the daemon binary.
#![cfg(unix)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ct_edge::shutdown::EDGE_RESTARTING_CLOSE_CODE;
use ct_edge::transport::build_client_endpoint;

/// A port free for UDP AND TCP: the edge binds its listen address for both.
fn free_port() -> u16 {
    loop {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_closes_a_connected_agent_with_the_restart_code_1192() {
    let dir = std::env::temp_dir().join(format!("ct-edge-sigterm-1192-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_out = dir.join("edge-cert.der");
    let err_out = dir.join("stderr.log");

    // Another test can take the port between the check and the edge's bind; the edge then exits at
    // once. Seen as such (not as a missing certificate after 30 s) it only means: next port.
    let mut attempts = 0;
    let (mut child, port, der) = 'spawned: loop {
        attempts += 1;
        let port = free_port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_ct-edge"))
            .env_clear()
            .env("CT_EDGE_LISTEN", format!("127.0.0.1:{port}"))
            .env("CT_EDGE_POW_DIFFICULTY", "1")
            .env("CT_EDGE_CERT_OUT", &cert_out)
            .env("CT_EDGE_SHUTDOWN_GRACE_SECS", "20")
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&err_out).unwrap())
            .spawn()
            .expect("spawn ct-edge");

        // Wait for the published CA root, then connect like an agent would.
        let t0 = Instant::now();
        loop {
            if let Some(st) = child.try_wait().unwrap() {
                let log = std::fs::read_to_string(&err_out).unwrap_or_default();
                assert!(log.contains("AddrInUse") && attempts < 5, "edge exited at start with {st:?}: {log}");
                let _ = std::fs::remove_file(&cert_out);
                continue 'spawned;
            }
            if let Ok(b) = std::fs::read(&cert_out) {
                if !b.is_empty() {
                    break 'spawned (child, port, b);
                }
            }
            if t0.elapsed() > Duration::from_secs(30) {
                let _ = child.kill();
                panic!("edge did not publish its certificate: {}", std::fs::read_to_string(&err_out).unwrap_or_default());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let pid = child.id();
    let client = build_client_endpoint(rustls::pki_types::CertificateDer::from(der)).unwrap();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let conn = {
        let mut last = String::new();
        let mut got = None;
        for _ in 0..50 {
            match client.connect(addr, "localhost").unwrap().await {
                Ok(c) => {
                    got = Some(c);
                    break;
                }
                Err(e) => {
                    last = e.to_string();
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
        got.unwrap_or_else(|| panic!("could not connect to the edge: {last}"))
    };
    // Give the edge's accept task time to register the connection.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let started = Instant::now();
    let status = Command::new("kill").args(["-TERM", &pid.to_string()]).status().unwrap();
    assert!(status.success());

    let seen = tokio::time::timeout(Duration::from_secs(10), conn.closed())
        .await
        .expect("the agent must be told within seconds, not after an idle timeout");
    match seen {
        quinn::ConnectionError::ApplicationClosed(c) => {
            assert_eq!(u64::from(c.error_code), u64::from(EDGE_RESTARTING_CLOSE_CODE));
        }
        other => panic!("expected ApplicationClosed({EDGE_RESTARTING_CLOSE_CODE}), got {other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(8), "close took {:?}", started.elapsed());

    // The process leaves on its own, long before the 20 s drain deadline.
    let exit_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            assert!(st.success(), "edge exited with {st:?}");
            break;
        }
        if Instant::now() > exit_deadline {
            let _ = child.kill();
            panic!("edge did not exit after SIGTERM within 15 s");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}
