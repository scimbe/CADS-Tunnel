//! Cross tests: the ML-KEM-768 and ML-DSA-65 code `ct_common::ctwrap` uses (libcrux) against
//! independent implementations -- AWS-LC (through `aws-lc-rs`) and RustCrypto `ml-kem` /
//! `ml-dsa`. An error shared by an implementation and its own tests shows up here.
//!
//! Native only: `aws-lc-rs` is a C library, and the RustCrypto crates are test-only
//! dependencies.
#![cfg(not(target_arch = "wasm32"))]

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use ct_common::ctwrap::hybrid_sig::{mldsa_raw, MLDSA65_PK_LEN, MLDSA65_SIG_LEN};
use ct_common::ctwrap::mlkem::{MlKemCiphertext, MlKemKeypair, MlKemPublicKey, MLKEM768_CT_LEN};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

const RUNS: usize = 200;

fn bytes<const N: usize>(rng: &mut ChaCha20Rng) -> [u8; N] {
    let mut b = [0u8; N];
    rng.fill_bytes(&mut b);
    b
}

#[test]
fn mlkem768_interoperates_with_aws_lc_in_both_directions() {
    let mut rng = ChaCha20Rng::from_seed([42; 32]);
    for i in 0..RUNS {
        // AWS-LC generates, we encapsulate, AWS-LC decapsulates.
        let aws_dk = DecapsulationKey::generate(&ML_KEM_768).unwrap();
        let aws_ek = aws_dk.encapsulation_key().unwrap().key_bytes().unwrap();
        let ours = MlKemPublicKey::from_bytes(aws_ek.as_ref()).expect("an AWS-LC key passes our check");
        let (ct, ss) = ours.encapsulate(&mut rng);
        let aws_ss = aws_dk.decapsulate(Ciphertext::from(&ct[..])).unwrap();
        assert_eq!(aws_ss.as_ref(), ss.as_bytes(), "direction 1, run {i}");

        // We generate, AWS-LC encapsulates, we decapsulate.
        let kp = MlKemKeypair::generate(&mut rng);
        let (aws_ct, aws_ss) =
            EncapsulationKey::new(&ML_KEM_768, kp.public().as_bytes()).unwrap().encapsulate().unwrap();
        let ct: MlKemCiphertext = aws_ct.as_ref().try_into().unwrap();
        assert_eq!(kp.decapsulate(&ct).as_bytes(), aws_ss.as_ref(), "direction 2, run {i}");

        // AWS-LC imports our expanded key and decapsulates our ciphertext.
        let imported = DecapsulationKey::new(&ML_KEM_768, kp.expanded_secret()).unwrap();
        let (ct, ss) = kp.public().encapsulate(&mut rng);
        assert_eq!(imported.decapsulate(Ciphertext::from(&ct[..])).unwrap().as_ref(), ss.as_bytes(), "import, run {i}");

        // Implicit rejection: a modified ciphertext gives the same pseudo-random secret in both.
        let mut bad = ct;
        bad[i % MLKEM768_CT_LEN] ^= 1 << (i % 8);
        let rejected = kp.decapsulate(&bad);
        assert_ne!(rejected.as_bytes(), ss.as_bytes());
        assert_eq!(
            imported.decapsulate(Ciphertext::from(&bad[..])).unwrap().as_ref(),
            rejected.as_bytes(),
            "implicit rejection, run {i}"
        );

        // We import AWS-LC's expanded key.
        let ours = MlKemKeypair::from_expanded(aws_dk.key_bytes().unwrap().as_ref()).expect("AWS-LC dk passes our check");
        let (aws_ct, aws_ss) = EncapsulationKey::new(&ML_KEM_768, aws_ek.as_ref()).unwrap().encapsulate().unwrap();
        let ct: MlKemCiphertext = aws_ct.as_ref().try_into().unwrap();
        assert_eq!(ours.decapsulate(&ct).as_bytes(), aws_ss.as_ref(), "import 2, run {i}");
    }
}

#[test]
fn an_out_of_range_encapsulation_key_is_refused_by_both() {
    let kp = MlKemKeypair::from_seed(&[7; 64]);
    let mut ek = *kp.public().as_bytes();
    ek[0] = 0xff;
    ek[1] = 0xff;
    assert!(MlKemPublicKey::from_bytes(&ek).is_err());
    let aws_refuses = match EncapsulationKey::new(&ML_KEM_768, &ek) {
        Err(_) => true,
        Ok(k) => k.encapsulate().is_err(),
    };
    assert!(aws_refuses, "AWS-LC refuses the same key");
}

/// RustCrypto `ml-kem`: the same seed gives the same key pair, the same encapsulation
/// randomness the same ciphertext and secret, bit for bit.
#[test]
#[allow(deprecated)] // `encapsulate_deterministic` is the crate's known-answer interface.
fn mlkem768_is_bit_identical_to_rustcrypto_ml_kem() {
    use ml_kem::{Decapsulate, ExpandedKeyEncoding, KeyExport};
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    for i in 0..RUNS {
        let seed: [u8; 64] = bytes(&mut rng);
        let ours = MlKemKeypair::from_seed(&seed);
        let theirs = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(seed));
        assert_eq!(theirs.encapsulation_key().to_bytes().as_slice(), ours.public().as_bytes(), "ek, run {i}");
        assert_eq!(theirs.to_expanded_bytes().as_slice(), ours.expanded_secret(), "dk, run {i}");

        let m: [u8; 32] = bytes(&mut rng);
        let (our_ct, our_ss) = ours.public().encapsulate_derand(&m);
        let (their_ct, their_ss) = theirs.encapsulation_key().encapsulate_deterministic(&ml_kem::B32::from(m));
        assert_eq!(their_ct.as_slice(), &our_ct[..], "ciphertext, run {i}");
        assert_eq!(their_ss.as_slice(), our_ss.as_bytes(), "shared secret, run {i}");

        // Cross decapsulation, including a modified ciphertext.
        assert_eq!(theirs.decapsulate(&their_ct).as_slice(), ours.decapsulate(&our_ct).as_bytes());
        let mut bad = our_ct;
        bad[(i * 7) % MLKEM768_CT_LEN] ^= 0x10;
        let bad_theirs = ml_kem::array::Array::try_from(&bad[..]).unwrap();
        assert_eq!(theirs.decapsulate(&bad_theirs).as_slice(), ours.decapsulate(&bad).as_bytes(), "rejection, run {i}");
    }
}

/// RustCrypto `ml-dsa`: same seed, same keys; deterministic signatures are bit identical; each
/// verifies the other's signatures and rejects a modified one.
#[test]
#[allow(deprecated)] // `to_expanded` is deprecated as a storage form; here it is the value under test.
fn mldsa65_is_bit_identical_to_rustcrypto_ml_dsa() {
    use ml_dsa::signature::Keypair;
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey};
    let mut rng = ChaCha20Rng::from_seed([2; 32]);
    for i in 0..40 {
        let seed: [u8; 32] = bytes(&mut rng);
        let (our_pk, our_sk) = mldsa_raw::keygen(&seed);
        let theirs = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
        let their_pk = theirs.verifying_key().encode();
        assert_eq!(their_pk.as_slice(), &our_pk[..], "pk, run {i}");
        assert_eq!(theirs.expanded_key().to_expanded().as_slice(), &our_sk[..], "sk, run {i}");

        let mut msg = vec![0u8; 1 + (i * 37) % 900];
        rng.fill_bytes(&mut msg);
        let ctx = &b"ct-hybrid-sig-v1 cross test context"[..i % 35];

        let ours = mldsa_raw::sign(&our_sk, &msg, ctx, [0u8; 32]).unwrap();
        let their_sig = theirs.expanded_key().sign_deterministic(&msg, ctx).unwrap();
        assert_eq!(their_sig.encode().as_slice(), &ours[..], "deterministic signature, run {i}");

        // They verify ours (hedged), we verify theirs.
        let hedged = mldsa_raw::sign(&our_sk, &msg, ctx, bytes(&mut rng)).unwrap();
        let parsed = Signature::<MlDsa65>::try_from(&hedged[..]).unwrap();
        let vk = VerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::try_from(&our_pk[..]).unwrap());
        assert!(vk.verify_with_context(&msg, ctx, &parsed), "they verify ours, run {i}");
        let their_bytes: [u8; MLDSA65_SIG_LEN] = their_sig.encode().as_slice().try_into().unwrap();
        let their_pk_bytes: [u8; MLDSA65_PK_LEN] = their_pk.as_slice().try_into().unwrap();
        assert!(mldsa_raw::verify(&their_pk_bytes, &msg, ctx, &their_bytes), "we verify theirs, run {i}");

        // Both reject a modified message, a modified context and a modified signature.
        let mut other_msg = msg.clone();
        other_msg[0] ^= 1;
        assert!(!mldsa_raw::verify(&their_pk_bytes, &other_msg, ctx, &their_bytes));
        assert!(!vk.verify_with_context(&other_msg, ctx, &parsed));
        assert!(!mldsa_raw::verify(&their_pk_bytes, &msg, b"other context", &their_bytes));
        let mut bad = their_bytes;
        bad[(i * 53) % MLDSA65_SIG_LEN] ^= 0x04;
        assert!(!mldsa_raw::verify(&their_pk_bytes, &msg, ctx, &bad), "we reject a modified signature, run {i}");
        if let Ok(parsed_bad) = Signature::<MlDsa65>::try_from(&bad[..]) {
            assert!(!vk.verify_with_context(&msg, ctx, &parsed_bad), "they reject it too, run {i}");
        }
    }
}
