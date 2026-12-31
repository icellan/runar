runar::native_contract! {
    #[path = "SPHINCSWallet.runar.rs"]
    mod contract;
}

use contract::*;
use runar::prelude::{check_sig, hash160, slh_keygen, slh_sign, verify_slh_dsa_sha2_128s, SLH_SHA2_128S, ALICE, BOB};

fn setup_keys() -> (Vec<u8>, Vec<u8>, runar::prelude::SlhKeyPair, Vec<u8>) {
    let ecdsa_pub_key = ALICE.pub_key.to_vec();
    let ecdsa_pub_key_hash = hash160(&ecdsa_pub_key);

    let params = &SLH_SHA2_128S;
    let seed = vec![0x42u8; 3 * params.n];
    let kp = slh_keygen(params, Some(&seed));
    let slhdsa_pub_key_hash = hash160(&kp.pk);

    (ecdsa_pub_key, ecdsa_pub_key_hash, kp, slhdsa_pub_key_hash)
}



#[test]
fn test_spend() {
    let (ecdsa_pub_key, ecdsa_pub_key_hash, kp, slhdsa_pub_key_hash) = setup_keys();

    let c = SPHINCSWallet {
        ecdsa_pub_key_hash,
        slhdsa_pub_key_hash,
    };

    // Real ECDSA signature
    let ecdsa_sig = ALICE.sign_test_message();

    // SLH-DSA-sign the ECDSA signature bytes
    let slhdsa_sig = slh_sign(&SLH_SHA2_128S, &ecdsa_sig, &kp.sk);

    c.spend(&slhdsa_sig, &kp.pk, &ecdsa_sig, &ecdsa_pub_key);
}

#[test]
fn test_spend_multiple_messages() {
    // SLH-DSA is stateless — same SLH-DSA keypair can sign many ECDSA sigs.
    // We demonstrate this by spending with two different ECDSA keys (Alice, Bob),
    // each producing a distinct real ECDSA signature that the same SLH-DSA key signs.
    let params = &SLH_SHA2_128S;
    let seed = vec![0x42u8; 3 * params.n];
    let kp = slh_keygen(params, Some(&seed));
    let slhdsa_pub_key_hash = hash160(&kp.pk);

    // Spend 1: Alice's ECDSA key
    let alice_pk = ALICE.pub_key.to_vec();
    let alice_sig = ALICE.sign_test_message();
    let slhdsa_sig1 = slh_sign(&SLH_SHA2_128S, &alice_sig, &kp.sk);
    let c1 = SPHINCSWallet {
        ecdsa_pub_key_hash: hash160(&alice_pk),
        slhdsa_pub_key_hash: slhdsa_pub_key_hash.clone(),
    };
    c1.spend(&slhdsa_sig1, &kp.pk, &alice_sig, &alice_pk);

    // Spend 2: Bob's ECDSA key — different ECDSA sig, same SLH-DSA keypair
    let bob_pk = BOB.pub_key.to_vec();
    let bob_sig = BOB.sign_test_message();
    let slhdsa_sig2 = slh_sign(&SLH_SHA2_128S, &bob_sig, &kp.sk);
    let c2 = SPHINCSWallet {
        ecdsa_pub_key_hash: hash160(&bob_pk),
        slhdsa_pub_key_hash,
    };
    c2.spend(&slhdsa_sig2, &kp.pk, &bob_sig, &bob_pk);
}

#[test]
fn test_spend_tampered_slhdsa() {
    let (ecdsa_pub_key, ecdsa_pub_key_hash, kp, slhdsa_pub_key_hash) = setup_keys();

    let c = SPHINCSWallet {
        ecdsa_pub_key_hash,
        slhdsa_pub_key_hash,
    };

    let ecdsa_sig = ALICE.sign_test_message();
    let mut slhdsa_sig = slh_sign(&SLH_SHA2_128S, &ecdsa_sig, &kp.sk);
    slhdsa_sig[0] ^= 0xff; // tamper

    let result = std::panic::catch_unwind(|| c.spend(&slhdsa_sig, &kp.pk, &ecdsa_sig, &ecdsa_pub_key));
    assert!(result.is_err(), "expected spend to fail with tampered SLH-DSA signature");
}

#[test]
fn test_spend_wrong_ecdsa_sig() {
    let (ecdsa_pub_key, ecdsa_pub_key_hash, kp, slhdsa_pub_key_hash) = setup_keys();

    let c = SPHINCSWallet {
        ecdsa_pub_key_hash,
        slhdsa_pub_key_hash,
    };

    // Sign one ECDSA sig with SLH-DSA, but provide different ECDSA sig to contract
    let ecdsa_sig1 = ALICE.sign_test_message();
    let slhdsa_sig = slh_sign(&SLH_SHA2_128S, &ecdsa_sig1, &kp.sk);

    let ecdsa_sig2 = vec![0x30, 0xFF];

    let result = std::panic::catch_unwind(|| c.spend(&slhdsa_sig, &kp.pk, &ecdsa_sig2, &ecdsa_pub_key));
    assert!(result.is_err(), "expected spend to fail when SLH-DSA signed wrong ECDSA sig");
}

/// Isolates the SLH-DSA message binding (F-1141). The ECDSA signature handed to
/// `spend` is Alice's valid one and every key commitment matches, so the only
/// defect is that the SLH-DSA proof authenticates a DIFFERENT message (Bob's
/// ECDSA signature bytes). An accepted control with the same `spend` inputs
/// except for the SLH-DSA proof runs first, and the panic message must name the
/// SLH-DSA assertion rather than the earlier ECDSA ones.
#[test]
fn test_spend_slhdsa_proof_for_different_message() {
    let (ecdsa_pub_key, ecdsa_pub_key_hash, kp, slhdsa_pub_key_hash) = setup_keys();

    let c = SPHINCSWallet {
        ecdsa_pub_key_hash: ecdsa_pub_key_hash.clone(),
        slhdsa_pub_key_hash,
    };

    let alice_sig = ALICE.sign_test_message();
    let other_msg = BOB.sign_test_message(); // a different, well-formed ECDSA signature
    assert_ne!(alice_sig, other_msg, "fixture error: the two ECDSA signatures must differ");

    let authorizes_alice = slh_sign(&SLH_SHA2_128S, &alice_sig, &kp.sk);
    let authorizes_other = slh_sign(&SLH_SHA2_128S, &other_msg, &kp.sk);

    // Preconditions: the proof is genuine for its own message but does not
    // authenticate Alice's signature, and the ECDSA step passes for Alice.
    assert!(check_sig(&alice_sig, &ecdsa_pub_key), "fixture error: ECDSA step must pass");
    assert_eq!(hash160(&ecdsa_pub_key), ecdsa_pub_key_hash, "fixture error: ECDSA commitment must match");
    assert!(verify_slh_dsa_sha2_128s(&other_msg, &authorizes_other, &kp.pk));
    assert!(!verify_slh_dsa_sha2_128s(&alice_sig, &authorizes_other, &kp.pk));

    // Accepted control.
    c.spend(&authorizes_alice, &kp.pk, &alice_sig, &ecdsa_pub_key);

    let err = std::panic::catch_unwind(|| c.spend(&authorizes_other, &kp.pk, &alice_sig, &ecdsa_pub_key))
        .expect_err("expected spend to fail when the SLH-DSA proof is for a different message");
    let msg = err
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    assert!(
        msg.contains("verify_slh_dsa_sha2_128s"),
        "rejection must come from the SLH-DSA assertion, got: {msg:?}"
    );
}

#[test]
fn test_spend_wrong_ecdsa_pub_key_hash() {
    let (_, ecdsa_pub_key_hash, kp, slhdsa_pub_key_hash) = setup_keys();

    let c = SPHINCSWallet {
        ecdsa_pub_key_hash,
        slhdsa_pub_key_hash,
    };

    // Different ECDSA pubkey whose hash160 won't match
    let wrong_ecdsa_pub_key = {
        let mut k = vec![0x03u8];
        k.extend_from_slice(&[0xffu8; 32]);
        k
    };

    let ecdsa_sig = ALICE.sign_test_message();
    let slhdsa_sig = slh_sign(&SLH_SHA2_128S, &ecdsa_sig, &kp.sk);

    let result = std::panic::catch_unwind(|| c.spend(&slhdsa_sig, &kp.pk, &ecdsa_sig, &wrong_ecdsa_pub_key));
    assert!(result.is_err(), "expected spend to fail with wrong ECDSA public key hash");
}

/// Isolates the ECDSA key commitment (F-1142). The witness is internally
/// consistent for Bob (Bob's real key, Bob's real signature, SLH-DSA
/// authorization over Bob's signature), so a backend ECDSA failure cannot
/// explain a rejection. Only the stored ECDSA commitment differs between the
/// accepted control (Bob's) and the rejection (Alice's), and the panic must
/// name the commitment assertion.
#[test]
fn test_spend_bob_witness_binds_to_ecdsa_commitment() {
    let (_, alice_hash, kp, slhdsa_pub_key_hash) = setup_keys();

    let bob_pk = BOB.pub_key.to_vec();
    let bob_sig = BOB.sign_test_message();
    let slhdsa_sig = slh_sign(&SLH_SHA2_128S, &bob_sig, &kp.sk);

    let under_bob = SPHINCSWallet {
        ecdsa_pub_key_hash: hash160(&bob_pk),
        slhdsa_pub_key_hash: slhdsa_pub_key_hash.clone(),
    };
    under_bob.spend(&slhdsa_sig, &kp.pk, &bob_sig, &bob_pk);

    let under_alice = SPHINCSWallet {
        ecdsa_pub_key_hash: alice_hash,
        slhdsa_pub_key_hash,
    };
    let err = std::panic::catch_unwind(|| under_alice.spend(&slhdsa_sig, &kp.pk, &bob_sig, &bob_pk))
        .expect_err("expected spend to fail when only the ECDSA commitment changes to Alice's");
    let msg = err
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    assert!(
        msg.contains("hash160(pub_key) == self.ecdsa_pub_key_hash"),
        "rejection must come from the ECDSA commitment assertion, got: {msg:?}"
    );
}

#[test]
fn test_spend_wrong_slhdsa_pub_key_hash() {
    let (ecdsa_pub_key, ecdsa_pub_key_hash, _, slhdsa_pub_key_hash) = setup_keys();

    let c = SPHINCSWallet {
        ecdsa_pub_key_hash,
        slhdsa_pub_key_hash,
    };

    // Different SLH-DSA keypair whose hash160 won't match
    let wrong_seed = vec![0xffu8; 3 * SLH_SHA2_128S.n];
    let wrong_kp = slh_keygen(&SLH_SHA2_128S, Some(&wrong_seed));

    let ecdsa_sig = ALICE.sign_test_message();
    let slhdsa_sig = slh_sign(&SLH_SHA2_128S, &ecdsa_sig, &wrong_kp.sk);

    let result = std::panic::catch_unwind(|| c.spend(&slhdsa_sig, &wrong_kp.pk, &ecdsa_sig, &ecdsa_pub_key));
    assert!(result.is_err(), "expected spend to fail with wrong SLH-DSA public key hash");
}

#[test]
fn test_compile() {
    runar::compile_check(
        include_str!("SPHINCSWallet.runar.rs"),
        "SPHINCSWallet.runar.rs",
    )
    .unwrap();
}
