//! #905 follow-up: `CT_CLIENT_FORCE_TCP` was tested with `.is_ok()` (so `=0` forced TCP) and
//! `direct_bench` parsed `CT_CLIENT_ITERATIONS` with a silent default. Both are now strict:
//! a bad value is a startup error (exit 1, message names the variable), never a fallback.

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn client(force_tcp: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ct-client"));
    cmd.env_remove("CT_CLIENT_FORCE_TCP").env_remove("CT_CLIENT_MODE");
    if let Some(v) = force_tcp {
        cmd.env("CT_CLIENT_FORCE_TCP", v);
    }
    // A client that passes the flag check goes on to look for a capability / the network and may
    // run for a long time: give it a few seconds, then kill it and read what it said so far.
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("spawn ct-client");
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && child.try_wait().expect("try_wait").is_none() {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    child.wait_with_output().expect("collect ct-client output")
}

fn direct_bench(iterations: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_direct_bench"));
    cmd.env("CT_DIRECT_PROTO", "tcp")
        .env("CT_DIRECT_TARGET", "127.0.0.1:1")
        .env_remove("CT_BENCH_MODE")
        .env_remove("CT_CLIENT_ITERATIONS");
    if let Some(v) = iterations {
        cmd.env("CT_CLIENT_ITERATIONS", v);
    }
    cmd.output().expect("spawn direct_bench")
}

#[test]
fn force_tcp_with_an_unknown_value_fails_loudly() {
    for bad in ["2", "maybe", "tcp", "enabled"] {
        let o = client(Some(bad));
        let err = stderr(&o);
        assert!(!o.status.success(), "CT_CLIENT_FORCE_TCP={bad:?} must exit non-zero");
        assert!(
            err.contains("invalid CT_CLIENT_FORCE_TCP") && err.contains("expected"),
            "CT_CLIENT_FORCE_TCP={bad:?}: message must name the variable, got: {err}"
        );
    }
}

#[test]
fn force_tcp_known_values_pass_the_check() {
    for ok in [None, Some(""), Some("0"), Some("off"), Some("1"), Some(" YES ")] {
        let err = stderr(&client(ok));
        assert!(
            !err.contains("invalid CT_CLIENT_FORCE_TCP"),
            "CT_CLIENT_FORCE_TCP={ok:?} must be accepted, got: {err}"
        );
    }
}

#[test]
fn direct_bench_iterations_must_be_a_positive_integer() {
    for bad in ["abc", "0", "-3", "1.5", "10x"] {
        let o = direct_bench(Some(bad));
        let err = stderr(&o);
        assert!(!o.status.success(), "CT_CLIENT_ITERATIONS={bad:?} must exit non-zero");
        assert!(
            err.contains("invalid CT_CLIENT_ITERATIONS") && err.contains("positive integer"),
            "CT_CLIENT_ITERATIONS={bad:?}: message must name the variable, got: {err}"
        );
    }
}

#[test]
fn direct_bench_iterations_unset_empty_and_valid_pass_the_check() {
    for ok in [None, Some(""), Some("1"), Some("5")] {
        let err = stderr(&direct_bench(ok));
        assert!(
            !err.contains("invalid CT_CLIENT_ITERATIONS"),
            "CT_CLIENT_ITERATIONS={ok:?} must be accepted, got: {err}"
        );
    }
}
