//! #905: `direct_bench` read `CT_BENCH_MODE` with `matches!(.., "throughput" | "bulk")`, so a
//! misspelt value silently ran the latency bench and emitted well-formed `RESULT` rows for the
//! wrong measurement. An unknown value is now a startup error (non-zero exit, message lists the
//! valid modes); unset or empty keeps the default latency bench.

use std::process::{Command, Output};

/// Runs the binary against a closed local port: it never reaches a measurement, so the test
/// needs no echo server and stays fast. Only the mode check can differ between the cases.
fn run(mode: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_direct_bench"));
    cmd.env("CT_DIRECT_PROTO", "tcp")
        .env("CT_DIRECT_TARGET", "127.0.0.1:1")
        .env("CT_CLIENT_ITERATIONS", "1")
        .env_remove("CT_BENCH_MODE");
    if let Some(m) = mode {
        cmd.env("CT_BENCH_MODE", m);
    }
    cmd.output().expect("spawn direct_bench")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn unknown_bench_mode_fails_loudly_and_lists_the_valid_modes() {
    for bad in ["thruput", "Throughput", "stream", "udp", " throughput"] {
        let o = run(Some(bad));
        let err = stderr(&o);
        assert!(!o.status.success(), "CT_BENCH_MODE={bad:?} must exit non-zero");
        assert!(
            err.contains("unrecognized CT_BENCH_MODE")
                && err.contains("throughput")
                && err.contains("bulk"),
            "CT_BENCH_MODE={bad:?}: message must name the variable and list the valid modes, got: {err}"
        );
        assert!(
            !String::from_utf8_lossy(&o.stdout).contains("RESULT"),
            "CT_BENCH_MODE={bad:?} must not emit a RESULT row"
        );
    }
}

#[test]
fn unset_empty_and_valid_bench_modes_pass_the_mode_check() {
    // They go on to the (here: unreachable) measurement and fail THERE, not in the mode check.
    for ok in [None, Some(""), Some("throughput"), Some("bulk")] {
        let err = stderr(&run(ok));
        assert!(
            !err.contains("unrecognized CT_BENCH_MODE"),
            "CT_BENCH_MODE={ok:?} must be accepted, got: {err}"
        );
    }
}
