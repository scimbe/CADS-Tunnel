//! NIST ACVP known-answer tests for ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204), run
//! through the public API of `ct_common::ctwrap` -- the same functions the handshake and the
//! hybrid signature call.
//!
//! Vectors: `tests/vectors/acvp/*.json`, extracted by `scripts/ct-wrap-e2e/acvp-extract.py`
//! from usnistgov/ACVP-Server at the tag and SHA-256 values recorded in each file.
//!
//! Every test asserts the number of vectors it ran, so an empty or truncated vector file is a
//! failure, not a silent pass.

use ct_common::ctwrap::hybrid_sig::{mldsa_raw, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA65_SK_LEN};
use ct_common::ctwrap::mlkem::{MlKemKeypair, MlKemPublicKey, MLKEM768_CT_LEN};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/acvp").join(name);
    serde_json::from_slice(&std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    ct_common::hex::decode(&v.as_str().expect("hex string").to_ascii_lowercase()).expect("valid hex")
}

fn cases<'a>(doc: &'a Value, key: &str) -> &'a Vec<Value> {
    doc[key].as_array().unwrap_or_else(|| panic!("vector file has no `{key}`"))
}

#[test]
fn the_vector_files_name_their_nist_source() {
    for (file, set) in [("ml-kem-768.json", "ML-KEM-768"), ("ml-dsa-65.json", "ML-DSA-65")] {
        let doc = load(file);
        assert_eq!(doc["parameterSet"], set);
        assert_eq!(doc["source"]["repository"], "usnistgov/ACVP-Server");
        assert_eq!(doc["source"]["tag"], "v1.1.0.44");
        assert_eq!(doc["source"]["sha256"].as_object().unwrap().len(), 5);
    }
}

#[test]
fn mlkem768_key_generation_matches_acvp() {
    let doc = load("ml-kem-768.json");
    let mut n = 0;
    for t in cases(&doc, "keyGen") {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&hx(&t["d"]));
        seed[32..].copy_from_slice(&hx(&t["z"]));
        let kp = MlKemKeypair::from_seed(&seed);
        assert_eq!(kp.public().as_bytes()[..], hx(&t["ek"])[..], "ek, tcId {}", t["tcId"]);
        assert_eq!(kp.expanded_secret()[..], hx(&t["dk"])[..], "dk, tcId {}", t["tcId"]);
        n += 1;
    }
    assert_eq!(n, 25);
}

#[test]
fn mlkem768_encapsulation_matches_acvp() {
    let doc = load("ml-kem-768.json");
    let mut n = 0;
    for t in cases(&doc, "encapsulation") {
        let ek = MlKemPublicKey::from_bytes(&hx(&t["ek"])).expect("valid ek");
        let m: [u8; 32] = hx(&t["m"]).try_into().unwrap();
        let (ct, ss) = ek.encapsulate_derand(&m);
        assert_eq!(ct[..], hx(&t["c"])[..], "c, tcId {}", t["tcId"]);
        assert_eq!(ss.as_bytes()[..], hx(&t["k"])[..], "k, tcId {}", t["tcId"]);
        n += 1;
    }
    assert_eq!(n, 25);
}

#[test]
fn mlkem768_decapsulation_matches_acvp_including_implicit_rejection() {
    let doc = load("ml-kem-768.json");
    let (mut valid, mut rejected) = (0, 0);
    for t in cases(&doc, "decapsulation") {
        let kp = MlKemKeypair::from_expanded(&hx(&t["dk"])).expect("valid dk");
        let ct: [u8; MLKEM768_CT_LEN] = hx(&t["c"]).try_into().unwrap();
        // For a modified ciphertext `k` is the implicit-rejection value, which must match too.
        assert_eq!(kp.decapsulate(&ct).as_bytes()[..], hx(&t["k"])[..], "k, tcId {}", t["tcId"]);
        if t["testPassed"].as_bool().unwrap() {
            valid += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(valid + rejected, 10);
    assert!(valid > 0 && rejected > 0, "both valid and modified ciphertexts are covered");
}

#[test]
fn mlkem768_key_checks_match_acvp() {
    let doc = load("ml-kem-768.json");
    let (mut ek_ok, mut ek_bad) = (0, 0);
    for t in cases(&doc, "encapsulationKeyCheck") {
        let accepted = MlKemPublicKey::from_bytes(&hx(&t["ek"])).is_ok();
        assert_eq!(accepted, t["testPassed"].as_bool().unwrap(), "ek check, tcId {} ({})", t["tcId"], t["reason"]);
        if accepted {
            ek_ok += 1;
        } else {
            ek_bad += 1;
        }
    }
    assert_eq!(ek_ok + ek_bad, 10);
    assert!(ek_ok > 0 && ek_bad > 0);

    let (mut dk_ok, mut dk_bad) = (0, 0);
    for t in cases(&doc, "decapsulationKeyCheck") {
        let accepted = MlKemKeypair::from_expanded(&hx(&t["dk"])).is_ok();
        assert_eq!(accepted, t["testPassed"].as_bool().unwrap(), "dk check, tcId {} ({})", t["tcId"], t["reason"]);
        if accepted {
            dk_ok += 1;
        } else {
            dk_bad += 1;
        }
    }
    assert_eq!(dk_ok + dk_bad, 10);
    assert!(dk_ok > 0 && dk_bad > 0);
}

#[test]
fn mldsa65_key_generation_matches_acvp() {
    let doc = load("ml-dsa-65.json");
    let mut n = 0;
    for t in cases(&doc, "keyGen") {
        let seed: [u8; 32] = hx(&t["seed"]).try_into().unwrap();
        let (pk, sk) = mldsa_raw::keygen(&seed);
        assert_eq!(pk[..], hx(&t["pk"])[..], "pk, tcId {}", t["tcId"]);
        assert_eq!(sk[..], hx(&t["sk"])[..], "sk, tcId {}", t["tcId"]);
        n += 1;
    }
    assert_eq!(n, 25);
}

fn sig_gen(group: &str, deterministic: bool) -> usize {
    let doc = load("ml-dsa-65.json");
    let mut n = 0;
    for t in cases(&doc, group) {
        let sk: [u8; MLDSA65_SK_LEN] = hx(&t["sk"]).try_into().unwrap();
        let rnd: [u8; 32] = if deterministic { [0u8; 32] } else { hx(&t["rnd"]).try_into().unwrap() };
        let sig = mldsa_raw::sign(&sk, &hx(&t["message"]), &hx(&t["context"]), rnd).expect("signing succeeds");
        assert_eq!(sig[..], hx(&t["signature"])[..], "{group}, tcId {}", t["tcId"]);
        n += 1;
    }
    n
}

#[test]
fn mldsa65_deterministic_signing_matches_acvp() {
    assert_eq!(sig_gen("sigGenDeterministic", true), 15);
}

#[test]
fn mldsa65_hedged_signing_matches_acvp() {
    assert_eq!(sig_gen("sigGenHedged", false), 15);
}

#[test]
fn mldsa65_verification_matches_acvp_including_the_rejections() {
    let doc = load("ml-dsa-65.json");
    let (mut accepted, mut rejected) = (0, 0);
    for t in cases(&doc, "sigVer") {
        let pk: [u8; MLDSA65_PK_LEN] = hx(&t["pk"]).try_into().unwrap();
        let sig: [u8; MLDSA65_SIG_LEN] = hx(&t["signature"]).try_into().unwrap();
        let ok = mldsa_raw::verify(&pk, &hx(&t["message"]), &hx(&t["context"]), &sig);
        assert_eq!(ok, t["testPassed"].as_bool().unwrap(), "sigVer, tcId {} ({})", t["tcId"], t["reason"]);
        if ok {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(accepted + rejected, 15);
    assert!(accepted > 0 && rejected > 0);
}
