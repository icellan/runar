runar::native_contract! {
    #[path = "P256Wallet.runar.rs"]
    mod contract;
}

use contract::*;
use runar::prelude::{hash160, p256_keygen, p256_sign, ALICE};

fn setup_keys() -> (Vec<u8>, Vec<u8>, runar::prelude::P256KeyPair, Vec<u8>) {
    let ecdsa_pub_key = ALICE.pub_key.to_vec();
    let ecdsa_pub_key_hash = hash160(&ecdsa_pub_key);

    let kp = p256_keygen();
    let p256_pub_key_hash = hash160(&kp.pk_compressed);

    (ecdsa_pub_key, ecdsa_pub_key_hash, kp, p256_pub_key_hash)
}

#[test]
fn test_spend() {
    let (ecdsa_pub_key, ecdsa_pub_key_hash, kp, p256_pub_key_hash) = setup_keys();

    let c = P256Wallet {
        ecdsa_pub_key_hash,
        p256_pub_key_hash,
    };

    // Real secp256k1 signature (sig bytes ARE the P-256 message)
    let ecdsa_sig = ALICE.sign_test_message();

    // P-256-sign the secp256k1 signature bytes
    let p256_sig = p256_sign(&ecdsa_sig, &kp);

    c.spend(&p256_sig, &kp.pk_compressed, &ecdsa_sig, &ecdsa_pub_key);
}

#[test]
fn test_spend_tampered_p256_sig() {
    let (ecdsa_pub_key, ecdsa_pub_key_hash, kp, p256_pub_key_hash) = setup_keys();

    let c = P256Wallet {
        ecdsa_pub_key_hash,
        p256_pub_key_hash,
    };

    let ecdsa_sig = ALICE.sign_test_message();
    let mut p256_sig = p256_sign(&ecdsa_sig, &kp);
    p256_sig[0] ^= 0xff; // tamper

    let result = std::panic::catch_unwind(|| c.spend(&p256_sig, &kp.pk_compressed, &ecdsa_sig, &ecdsa_pub_key));
    assert!(result.is_err(), "expected spend to fail with tampered P-256 signature");
}

// F-0845: the case `test_spend_wrong_ecdsa_sig` used to be named for. The
// secp256k1 signature is VALID and both key-hash commitments match; the P-256
// key signs a different, benign message instead of the secp256k1 signature
// bytes. Every earlier gate passes (asserted below), so the only assert that
// can fire is the verify_ecdsa_p256 binding of the P-256 signature to the
// secp256k1 signature bytes, and the panic payload must say so.
#[test]
fn test_spend_p256_signed_different_message() {
    use runar::prelude::{check_sig, verify_ecdsa_p256};

    let (ecdsa_pub_key, ecdsa_pub_key_hash, kp, p256_pub_key_hash) = setup_keys();

    let c = P256Wallet {
        ecdsa_pub_key_hash: ecdsa_pub_key_hash.clone(),
        p256_pub_key_hash: p256_pub_key_hash.clone(),
    };

    let ecdsa_sig = ALICE.sign_test_message();
    let other_msg = b"a different benign test message".to_vec();
    let other_msg_sig = p256_sign(&other_msg, &kp);

    // Earlier gates all pass.
    assert_eq!(hash160(&ecdsa_pub_key), ecdsa_pub_key_hash);
    assert!(check_sig(&ecdsa_sig, &ecdsa_pub_key), "setup: the secp256k1 signature must be valid");
    assert_eq!(hash160(&kp.pk_compressed), p256_pub_key_hash);
    // The P-256 signature is genuine over the bytes it actually signed, not over the secp256k1 sig.
    assert!(verify_ecdsa_p256(&other_msg, &other_msg_sig, &kp.pk_compressed));
    assert!(!verify_ecdsa_p256(&ecdsa_sig, &other_msg_sig, &kp.pk_compressed));

    // The honest spend with the same keys passes, so the only difference is the P-256 message.
    let honest = p256_sign(&ecdsa_sig, &kp);
    c.spend(&honest, &kp.pk_compressed, &ecdsa_sig, &ecdsa_pub_key);

    let err = std::panic::catch_unwind(|| {
        c.spend(&other_msg_sig, &kp.pk_compressed, &ecdsa_sig, &ecdsa_pub_key)
    })
    .expect_err("expected spend to fail when P-256 signed a different message");
    let msg = err
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    assert!(
        msg.contains("verify_ecdsa_p256"),
        "expected the verify_ecdsa_p256 assertion to fire, got panic: {msg:?}"
    );
}

// Truncated secp256k1 signature: rejected at the secp256k1 check_sig gate (an
// encoding / secp256k1-layer failure) before the P-256 layer is reached.
// Renamed from `test_spend_wrong_ecdsa_sig`, whose name and comment claimed to
// test P-256 message binding.
#[test]
fn test_spend_truncated_secp256k1_sig() {
    let (ecdsa_pub_key, ecdsa_pub_key_hash, kp, p256_pub_key_hash) = setup_keys();

    let c = P256Wallet {
        ecdsa_pub_key_hash,
        p256_pub_key_hash,
    };

    // P-256-sign one secp256k1 sig, but provide a truncated (invalid) sig to contract
    let ecdsa_sig1 = ALICE.sign_test_message();
    let p256_sig = p256_sign(&ecdsa_sig1, &kp);

    let ecdsa_sig2 = vec![0x30, 0xFF]; // different sig bytes

    let result = std::panic::catch_unwind(|| c.spend(&p256_sig, &kp.pk_compressed, &ecdsa_sig2, &ecdsa_pub_key));
    assert!(result.is_err(), "expected spend to fail with a truncated secp256k1 signature");
}

#[test]
fn test_spend_wrong_ecdsa_pub_key_hash() {
    let (_, ecdsa_pub_key_hash, kp, p256_pub_key_hash) = setup_keys();

    let c = P256Wallet {
        ecdsa_pub_key_hash,
        p256_pub_key_hash,
    };

    // Different secp256k1 pubkey whose hash160 won't match
    let wrong_ecdsa_pub_key = {
        let mut k = vec![0x03u8];
        k.extend_from_slice(&[0xffu8; 32]);
        k
    };

    let ecdsa_sig = ALICE.sign_test_message();
    let p256_sig = p256_sign(&ecdsa_sig, &kp);

    let result = std::panic::catch_unwind(|| c.spend(&p256_sig, &kp.pk_compressed, &ecdsa_sig, &wrong_ecdsa_pub_key));
    assert!(result.is_err(), "expected spend to fail with wrong secp256k1 public key hash");
}

#[test]
fn test_spend_wrong_p256_pub_key_hash() {
    let (ecdsa_pub_key, ecdsa_pub_key_hash, _, p256_pub_key_hash) = setup_keys();

    let c = P256Wallet {
        ecdsa_pub_key_hash,
        p256_pub_key_hash,
    };

    // Different P-256 keypair whose hash160 won't match
    let wrong_kp = p256_keygen();

    let ecdsa_sig = ALICE.sign_test_message();
    let p256_sig = p256_sign(&ecdsa_sig, &wrong_kp);

    let result = std::panic::catch_unwind(|| c.spend(&p256_sig, &wrong_kp.pk_compressed, &ecdsa_sig, &ecdsa_pub_key));
    assert!(result.is_err(), "expected spend to fail with wrong P-256 public key hash");
}

#[test]
fn test_compile() {
    runar::compile_check(
        include_str!("P256Wallet.runar.rs"),
        "P256Wallet.runar.rs",
    )
    .unwrap();
}
