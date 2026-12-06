//! Native <-> wasm32 interoperability of suite ct-e2e/1.
//!
//! The guest is the production code of `ct_common::ctwrap` compiled for
//! wasm32-unknown-unknown; this program runs it in wasmtime next to the same code compiled
//! natively and checks:
//!
//! 1. **Vectors.** The wasm build reproduces `tests/fixtures/ct_e2e1_vectors.txt` byte for
//!    byte (message 1, message 2, confirmation, handshake hash, first transport records).
//! 2. **Cross runs.** wasm initiator with native responder and the other way round: same
//!    handshake hash, transport records open in both directions.
//! 3. **Negative, across the boundary.** A peer without the member's static ML-KEM secret and
//!    a replayed message 1 get no session from the wasm responder either.
//! 4. **Measurement** (`--bench N`): sizes and latency of the initiator authentication by KEM
//!    against the alternative, an ML-DSA-65 signature, native and wasm.
//!
//! Exit code 0 only if every check holds.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ct_common::channel::ChannelId;
use ct_common::ctwrap::e2e::{
    Initiator, Responder, CONFIRMATION_LEN, MESSAGE1_MIN_LEN, MESSAGE2_MIN_LEN,
};
use ct_common::ctwrap::hybrid_sig::{mldsa_raw, MLDSA65_PK_LEN, MLDSA65_SIG_LEN};
use ct_common::ctwrap::mlkem::{MlKemKeypair, MLKEM768_CT_LEN, MLKEM768_EK_LEN};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use wasmtime::{Engine, Instance, Linker, Memory, Module, Store, TypedFunc};

const I_NOISE: [u8; 32] = [0x11; 32];
const R_NOISE: [u8; 32] = [0x22; 32];
const I_MLKEM_SEED: [u8; 64] = [0x66; 64];
const R_MLKEM_SEED: [u8; 64] = [0x55; 64];
const CHANNEL: [u8; 32] = [0x77; 32];

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

/// One instance of the wasm guest.
struct Guest {
    store: Store<()>,
    memory: Memory,
    input: TypedFunc<u32, u32>,
    output: TypedFunc<(), u32>,
    call: TypedFunc<u32, i32>,
}

impl Guest {
    fn new(engine: &Engine, module: &Module) -> Self {
        let mut store = Store::new(engine, ());
        let mut linker = Linker::new(engine);
        // ct-common's wasm32 build links getrandom's browser backend. ct-e2e/1 takes every
        // random byte from the caller's generator; if the guest ever called out for system
        // randomness (or anything else), the call would trap and the run would fail.
        linker.define_unknown_imports_as_traps(module).expect("imports");
        let instance: Instance = linker.instantiate(&mut store, module).expect("instantiate");
        let memory = instance.get_memory(&mut store, "memory").expect("memory");
        let input = instance.get_typed_func(&mut store, "input").expect("input");
        let output = instance.get_typed_func(&mut store, "output").expect("output");
        let call = instance.get_typed_func(&mut store, "call").expect("call");
        Self { store, memory, input, output, call }
    }

    /// One operation. `None` if the guest refused (a handshake step failed).
    fn op(&mut self, op: u32, parts: &[&[u8]]) -> Option<Vec<u8>> {
        let bytes = parts.concat();
        let at = self.input.call(&mut self.store, bytes.len() as u32).expect("input()") as usize;
        self.memory.write(&mut self.store, at, &bytes).expect("write");
        let n = self.call.call(&mut self.store, op).expect("the guest trapped");
        if n < 0 {
            return None;
        }
        let at = self.output.call(&mut self.store, ()).expect("output()") as usize;
        let mut out = vec![0u8; n as usize];
        self.memory.read(&self.store, at, &mut out).expect("read");
        Some(out)
    }
}

fn hex(b: &[u8]) -> String {
    ct_common::hex::encode(b)
}

fn unhex(s: &str) -> Vec<u8> {
    ct_common::hex::decode(s).expect("hex")
}

struct Checks {
    failed: usize,
    passed: usize,
}

impl Checks {
    fn eq(&mut self, what: &str, got: &[u8], want: &[u8]) {
        if got == want {
            self.passed += 1;
        } else {
            self.failed += 1;
            let cut = |b: &[u8]| hex(&b[..b.len().min(24)]);
            println!("FAIL {what}: got {} bytes {}.., want {} bytes {}..", got.len(), cut(got), want.len(), cut(want));
        }
    }
    fn ok(&mut self, what: &str, cond: bool) {
        if cond {
            self.passed += 1;
        } else {
            self.failed += 1;
            println!("FAIL {what}");
        }
    }
}

fn median(mut v: Vec<Duration>) -> f64 {
    v.sort();
    v[v.len() / 2].as_secs_f64() * 1e6
}

fn time<T>(n: usize, mut f: impl FnMut() -> T) -> f64 {
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        let r = f();
        samples.push(t.elapsed());
        std::hint::black_box(r);
    }
    median(samples)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: {} <guest.wasm> <ct_e2e1_vectors.txt> [--bench N]", args[0]);
        std::process::exit(2);
    }
    let bench = args.iter().position(|a| a == "--bench").map(|i| args[i + 1].parse::<usize>().expect("N"));
    let engine = Engine::default();
    let module = Module::from_file(&engine, &args[1]).expect("guest module");
    let imports: Vec<String> = module.imports().map(|i| format!("{}::{}", i.module(), i.name())).collect();
    println!("guest: {} bytes, {} imports (all defined as traps)", std::fs::metadata(&args[1]).unwrap().len(), imports.len());
    let fixture: BTreeMap<String, Vec<u8>> = std::fs::read_to_string(&args[2])
        .expect("vectors")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split_once('=').map(|(k, v)| (k.to_string(), unhex(v))).expect("key=hex"))
        .collect();

    let mut c = Checks { failed: 0, passed: 0 };
    let i_kem = MlKemKeypair::from_seed(&I_MLKEM_SEED);
    let r_kem = MlKemKeypair::from_seed(&R_MLKEM_SEED);
    let i_pub = x25519_public(&I_NOISE);
    let r_pub = x25519_public(&R_NOISE);
    let channel = ChannelId(CHANNEL);

    // 1. The pinned vectors, wasm on both sides.
    for name in ["v1", "v2", "v3"] {
        let f = |k: &str| fixture[&format!("{name}.{k}")].clone();
        let (mut wi, mut wr) = (Guest::new(&engine, &module), Guest::new(&engine, &module));
        let msg1 = wi
            .op(1, &[&f("in.initiator_rng_chacha20_seed"), &CHANNEL, &I_NOISE, &I_MLKEM_SEED, &r_pub, r_kem.public().as_bytes(), &f("in.payload1")])
            .expect("wasm initiator start");
        c.eq(&format!("{name} wasm msg1"), &msg1, &f("out.msg1"));
        let seen = wr.op(3, &[&f("in.responder_rng_chacha20_seed"), &CHANNEL, &R_NOISE, &R_MLKEM_SEED, &msg1]).expect("wasm read1");
        c.eq(&format!("{name} wasm responder sees initiator key and offer"), &seen, &[&i_pub[..], &f("in.payload1")].concat());
        let msg2 = wr.op(4, &[i_kem.public().as_bytes(), &f("in.payload2")]).expect("wasm write2");
        c.eq(&format!("{name} wasm msg2"), &msg2, &f("out.msg2"));
        let fin = wi.op(2, &[&msg2]).expect("wasm finish");
        c.eq(&format!("{name} wasm confirmation"), &fin[..CONFIRMATION_LEN], &f("out.confirmation"));
        c.eq(&format!("{name} wasm handshake hash"), &fin[32..64], &f("out.handshake_hash"));
        let hh = wr.op(5, &[&fin[..CONFIRMATION_LEN]]).expect("wasm confirm");
        c.eq(&format!("{name} wasm responder handshake hash"), &hh, &f("out.handshake_hash"));
        c.eq(&format!("{name} wasm transport i2r"), &wi.op(6, &[b"vector i2r"]).unwrap(), &f("out.transport_i2r"));
        c.eq(&format!("{name} wasm transport r2i"), &wr.op(6, &[b"vector r2i"]).unwrap(), &f("out.transport_r2i"));
    }

    // 2a. wasm initiator, native responder.
    {
        let mut wi = Guest::new(&engine, &module);
        let msg1 = wi.op(1, &[&[0xC1; 32], &CHANNEL, &I_NOISE, &I_MLKEM_SEED, &r_pub, r_kem.public().as_bytes(), b"offer"]).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0xC2; 32]);
        let (r, offer) = Responder::read_message1(&channel, &R_NOISE, &r_kem, &msg1, &mut rng).expect("native read1");
        c.eq("wasm->native offer", &offer, b"offer");
        c.eq("wasm->native peer static", r.peer_static(), &i_pub);
        let (msg2, pending) = r.write_message2(i_kem.public(), b"answer", &mut rng).unwrap();
        let fin = wi.op(2, &[&msg2]).expect("wasm finish against native");
        c.eq("wasm->native answer", &fin[96..], b"answer");
        c.eq("wasm->native responder key", &fin[64..96], &r_pub);
        let mut est = pending.confirm(&fin[..CONFIRMATION_LEN]).expect("native confirms the wasm initiator");
        c.eq("wasm->native handshake hash", &fin[32..64], &est.handshake_hash);
        let rec = wi.op(6, &[b"from wasm"]).unwrap();
        let mut buf = [0u8; 64];
        let n = est.transport.read_message(&rec, &mut buf).expect("native opens wasm record");
        c.eq("wasm->native record", &buf[..n], b"from wasm");
        let n = est.transport.write_message(b"from native", &mut buf).unwrap();
        c.eq("native->wasm record", &wi.op(7, &[&buf[..n]]).expect("wasm opens native record"), b"from native");
    }

    // 2b. native initiator, wasm responder.
    let (recorded_msg1, recorded_confirmation) = {
        let mut wr = Guest::new(&engine, &module);
        let mut rng = ChaCha20Rng::from_seed([0xD1; 32]);
        let (i, msg1) = Initiator::start(&channel, &I_NOISE, &i_kem, &r_pub, r_kem.public(), b"offer", &mut rng).unwrap();
        let seen = wr.op(3, &[&[0xD2; 32], &CHANNEL, &R_NOISE, &R_MLKEM_SEED, &msg1]).expect("wasm read1 of native msg1");
        c.eq("native->wasm peer static and offer", &seen, &[&i_pub[..], b"offer"].concat());
        let msg2 = wr.op(4, &[i_kem.public().as_bytes(), b"answer"]).unwrap();
        let (mut est, confirmation) = i.finish(&msg2).expect("native finish against wasm");
        c.eq("native->wasm answer", &est.payload, b"answer");
        let hh = wr.op(5, &[&confirmation]).expect("wasm confirms the native initiator");
        c.eq("native->wasm handshake hash", &hh, &est.handshake_hash);
        let mut buf = [0u8; 64];
        let n = est.transport.write_message(b"from native", &mut buf).unwrap();
        c.eq("native->wasm record", &wr.op(7, &[&buf[..n]]).expect("wasm opens"), b"from native");
        let rec = wr.op(6, &[b"from wasm"]).unwrap();
        let n = est.transport.read_message(&rec, &mut buf).expect("native opens");
        c.eq("wasm->native record", &buf[..n], b"from wasm");
        (msg1, confirmation)
    };

    // 3. Negative, at the wasm responder.
    {
        // Replay of the recorded message 1 with the recorded confirmation, three times.
        for replay in 0u8..3 {
            let mut wr = Guest::new(&engine, &module);
            let seen = wr.op(3, &[&[0xE0 + replay; 32], &CHANNEL, &R_NOISE, &R_MLKEM_SEED, &recorded_msg1]);
            c.ok("replay: message 1 is read", seen.is_some());
            c.ok("replay: message 2 is written", wr.op(4, &[i_kem.public().as_bytes(), b"answer"]).is_some());
            c.ok("replay: the recorded confirmation yields no session", wr.op(5, &[&recorded_confirmation]).is_none());
            c.ok("replay: no transport exists", wr.op(6, &[b"data"]).is_none());
        }
        // The member's X25519 secret with another ML-KEM secret (native impersonator).
        let other = MlKemKeypair::from_seed(&[0x99; 64]);
        let mut wr = Guest::new(&engine, &module);
        let mut rng = ChaCha20Rng::from_seed([0xF1; 32]);
        let (i, msg1) = Initiator::start(&channel, &I_NOISE, &other, &r_pub, r_kem.public(), b"", &mut rng).unwrap();
        wr.op(3, &[&[0xF2; 32], &CHANNEL, &R_NOISE, &R_MLKEM_SEED, &msg1]).expect("read1");
        let msg2 = wr.op(4, &[i_kem.public().as_bytes(), b""]).expect("write2");
        c.ok("impersonator cannot read message 2", i.finish(&msg2).is_err());
        c.ok("impersonator: no session at the wasm responder", wr.op(5, &[&[0u8; CONFIRMATION_LEN]]).is_none());
        // And the wasm initiator refuses a message 2 encapsulated against another key.
        let mut wi = Guest::new(&engine, &module);
        let msg1 = wi.op(1, &[&[0xF3; 32], &CHANNEL, &I_NOISE, &I_MLKEM_SEED, &r_pub, r_kem.public().as_bytes(), b""]).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0xF4; 32]);
        let (r, _) = Responder::read_message1(&channel, &R_NOISE, &r_kem, &msg1, &mut rng).unwrap();
        let (msg2, _) = r.write_message2(other.public(), b"", &mut rng).unwrap();
        c.ok("wasm initiator refuses a message 2 for another ML-KEM key", wi.op(2, &[&msg2]).is_none());
    }

    // In-band key renewal across the two builds: a session opened between wasm and native
    // renews its keys with the other build in each role, and what is not this renewal of
    // these keys is refused by both.
    {
        let previous = [0x3C; 32];
        let other = [0x3D; 32];
        // wasm initiator, native responder.
        let mut wi = Guest::new(&engine, &module);
        let msg1 = wi
            .op(21, &[&[0xA1; 32], &CHANNEL, &I_NOISE, &I_MLKEM_SEED, &r_pub, r_kem.public().as_bytes(), &previous, b"grant-i"])
            .expect("wasm renewal start");
        let mut rng = ChaCha20Rng::from_seed([0xA2; 32]);
        c.ok("renewal wasm->native: not accepted as a message that opens a session", Responder::read_message1(&channel, &R_NOISE, &r_kem, &msg1, &mut rng).is_err());
        c.ok("renewal wasm->native: not accepted for other keys", Responder::read_message1_renewal(&channel, &R_NOISE, &r_kem, &msg1, &other, &mut rng).is_err());
        let (r, offer) = Responder::read_message1_renewal(&channel, &R_NOISE, &r_kem, &msg1, &previous, &mut rng).expect("native reads the wasm renewal");
        c.eq("renewal wasm->native offer", &offer, b"grant-i");
        c.eq("renewal wasm->native peer static", r.peer_static(), &i_pub);
        let (msg2, pending) = r.write_message2(i_kem.public(), b"grant-r", &mut rng).unwrap();
        let fin = wi.op(2, &[&msg2]).expect("wasm finishes the renewal against native");
        c.eq("renewal wasm->native answer", &fin[96..], b"grant-r");
        let mut est = pending.confirm(&fin[..CONFIRMATION_LEN]).expect("native confirms the wasm renewal");
        c.eq("renewal wasm->native handshake hash", &fin[32..64], &est.handshake_hash);
        let rec = wi.op(6, &[b"new keys, from wasm"]).unwrap();
        let mut buf = [0u8; 64];
        let n = est.transport.read_message(&rec, &mut buf).expect("native opens a record under the renewed keys");
        c.eq("renewal wasm->native record", &buf[..n], b"new keys, from wasm");
        let n = est.transport.write_message(b"new keys, from native", &mut buf).unwrap();
        c.eq("renewal native->wasm record", &wi.op(7, &[&buf[..n]]).expect("wasm opens"), b"new keys, from native");

        // Native initiator, wasm responder; the next generation is bound to the one above.
        let previous = est.handshake_hash;
        let mut rng = ChaCha20Rng::from_seed([0xB1; 32]);
        let (i, msg1) = Initiator::start_renewal(&channel, &I_NOISE, &i_kem, &r_pub, r_kem.public(), b"grant-i", &previous, &mut rng).unwrap();
        let mut wr = Guest::new(&engine, &module);
        c.ok("renewal native->wasm: not accepted as a message that opens a session", wr.op(3, &[&[0xB2; 32], &CHANNEL, &R_NOISE, &R_MLKEM_SEED, &msg1]).is_none());
        c.ok("renewal native->wasm: not accepted for other keys", wr.op(23, &[&[0xB2; 32], &CHANNEL, &R_NOISE, &R_MLKEM_SEED, &other, &msg1]).is_none());
        let seen = wr.op(23, &[&[0xB2; 32], &CHANNEL, &R_NOISE, &R_MLKEM_SEED, &previous, &msg1]).expect("wasm reads the native renewal");
        c.eq("renewal native->wasm peer static and offer", &seen, &[&i_pub[..], b"grant-i"].concat());
        let msg2 = wr.op(4, &[i_kem.public().as_bytes(), b"grant-r"]).unwrap();
        let (mut est2, confirmation) = i.finish(&msg2).expect("native finishes the renewal against wasm");
        let hh = wr.op(5, &[&confirmation]).expect("wasm confirms the native renewal");
        c.eq("renewal native->wasm handshake hash", &hh, &est2.handshake_hash);
        c.ok("renewal: every generation has its own handshake hash", est2.handshake_hash != previous);
        let n = est2.transport.write_message(b"third keys", &mut buf).unwrap();
        c.eq("renewal native->wasm record", &wr.op(7, &[&buf[..n]]).expect("wasm opens"), b"third keys");
        // A message that opens a session is not a renewal either.
        let mut rng = ChaCha20Rng::from_seed([0xB3; 32]);
        let (_, opening) = Initiator::start(&channel, &I_NOISE, &i_kem, &r_pub, r_kem.public(), b"grant-i", &mut rng).unwrap();
        let mut wr = Guest::new(&engine, &module);
        c.ok("renewal: wasm refuses an opening message as a renewal", wr.op(23, &[&[0xB4; 32], &CHANNEL, &R_NOISE, &R_MLKEM_SEED, &previous, &opening]).is_none());
    }

    println!("interop: {} checks passed, {} failed", c.passed, c.failed);

    // 4. Measurement.
    if let Some(n) = bench {
        println!("\nmeasurement: median of {n} runs, microseconds; wasm = wasmtime {} (Cranelift)", "36");
        println!("sizes (bytes): message1={} message2={} (of which ct_init={}) confirmation={} grant.mlkem={}",
            MESSAGE1_MIN_LEN, MESSAGE2_MIN_LEN, MLKEM768_CT_LEN, CONFIRMATION_LEN, MLKEM768_EK_LEN);
        println!("alternative ML-DSA-65: signature={} verification key={}", MLDSA65_SIG_LEN, MLDSA65_PK_LEN);

        // Native: the four handshake steps.
        let mut seed = 0u64;
        let mut next = || {
            seed += 1;
            ChaCha20Rng::seed_from_u64(seed)
        };
        let n_start = time(n, || Initiator::start(&channel, &I_NOISE, &i_kem, &r_pub, r_kem.public(), b"", &mut next()).unwrap().1);
        let (_, msg1) = Initiator::start(&channel, &I_NOISE, &i_kem, &r_pub, r_kem.public(), b"", &mut next()).unwrap();
        let n_read1 = time(n, || Responder::read_message1(&channel, &R_NOISE, &r_kem, &msg1, &mut next()).unwrap().1);
        let mut write2 = Vec::new();
        let mut finish = Vec::new();
        let mut confirm = Vec::new();
        for _ in 0..n {
            let mut g = next();
            let (i, msg1) = Initiator::start(&channel, &I_NOISE, &i_kem, &r_pub, r_kem.public(), b"", &mut g).unwrap();
            let (r, _) = Responder::read_message1(&channel, &R_NOISE, &r_kem, &msg1, &mut g).unwrap();
            let t = Instant::now();
            let (msg2, pending) = r.write_message2(i_kem.public(), b"", &mut g).unwrap();
            write2.push(t.elapsed());
            let t = Instant::now();
            let (_, confirmation) = i.finish(&msg2).unwrap();
            finish.push(t.elapsed());
            let t = Instant::now();
            let est = pending.confirm(&confirmation).unwrap();
            confirm.push(t.elapsed());
            std::hint::black_box(est);
        }
        let (n_write2, n_finish, n_confirm) = (median(write2), median(finish), median(confirm));

        // The part the KEM authentication adds: one encapsulation and one decapsulation.
        let n_encaps = time(n, || i_kem.public().encapsulate(&mut next()));
        let (ct, _) = i_kem.public().encapsulate(&mut next());
        let n_decaps = time(n, || i_kem.decapsulate(&ct));
        // The alternative: one ML-DSA-65 signature and one verification over a 32-byte hash.
        let (pk, sk) = mldsa_raw::keygen(&[7u8; 32]);
        // The signing time depends on the message (rejection sampling): another one each run.
        let mut k = 0u64;
        let mut message = || {
            k += 1;
            let mut m = [0x5a; 32];
            m[..8].copy_from_slice(&k.to_le_bytes());
            m
        };
        let n_sign = time(n, || mldsa_raw::sign(&sk, &message(), b"", [0u8; 32]).unwrap());
        let sig = mldsa_raw::sign(&sk, &[0x5a; 32], b"", [0u8; 32]).unwrap();
        let n_verify = time(n, || mldsa_raw::verify(&pk, &[0x5a; 32], b"", &sig));

        // wasm: the same steps through the guest.
        let mut w_start = Vec::new();
        let mut w_read1 = Vec::new();
        let mut w_write2 = Vec::new();
        let mut w_finish = Vec::new();
        let mut w_confirm = Vec::new();
        let (mut wi, mut wr) = (Guest::new(&engine, &module), Guest::new(&engine, &module));
        for k in 0..n {
            let s1 = [(k % 251) as u8; 32];
            let s2 = [(k % 241) as u8 ^ 0x80; 32];
            let t = Instant::now();
            let msg1 = wi.op(1, &[&s1, &CHANNEL, &I_NOISE, &I_MLKEM_SEED, &r_pub, r_kem.public().as_bytes()]).unwrap();
            w_start.push(t.elapsed());
            let t = Instant::now();
            wr.op(3, &[&s2, &CHANNEL, &R_NOISE, &R_MLKEM_SEED, &msg1]).unwrap();
            w_read1.push(t.elapsed());
            let t = Instant::now();
            let msg2 = wr.op(4, &[i_kem.public().as_bytes()]).unwrap();
            w_write2.push(t.elapsed());
            let t = Instant::now();
            let fin = wi.op(2, &[&msg2]).unwrap();
            w_finish.push(t.elapsed());
            let t = Instant::now();
            wr.op(5, &[&fin[..CONFIRMATION_LEN]]).unwrap();
            w_confirm.push(t.elapsed());
        }
        let mut wg = Guest::new(&engine, &module);
        let wpk = wg.op(10, &[&[7u8; 32]]).unwrap();
        let w_sign = time(n, || wg.op(11, &[&message()]).unwrap());
        let wsig = wg.op(11, &[&[0x5a; 32]]).unwrap();
        c.eq("wasm ML-DSA-65 signature equals native", &wsig, &sig[..]);
        let w_verify = time(n, || wg.op(12, &[&wpk, &wsig, &[0x5a; 32]]).unwrap());

        println!("{:<44} {:>10} {:>10}", "step", "native", "wasm");
        for (what, a, b) in [
            ("initiator: start (message 1)", n_start, median(w_start)),
            ("responder: read message 1", n_read1, median(w_read1)),
            ("responder: write message 2 (2 encaps)", n_write2, median(w_write2)),
            ("initiator: finish (2 decaps) + confirmation", n_finish, median(w_finish)),
            ("responder: confirm", n_confirm, median(w_confirm)),
            ("alternative: ML-DSA-65 sign", n_sign, w_sign),
            ("alternative: ML-DSA-65 verify", n_verify, w_verify),
        ] {
            println!("{what:<44} {a:>10.1} {b:>10.1}");
        }
        println!("{:<44} {:>10.1} {:>10}", "KEM authentication adds: encaps (responder)", n_encaps, "-");
        println!("{:<44} {:>10.1} {:>10}", "KEM authentication adds: decaps (initiator)", n_decaps, "-");
        println!(
            "added bytes on the wire per handshake: KEM {} (ct_init) + {} (confirmation); ML-DSA-65 {} (signature, in a third message)",
            MLKEM768_CT_LEN, CONFIRMATION_LEN, MLDSA65_SIG_LEN
        );
    }
    if c.failed != 0 {
        std::process::exit(1);
    }
}
