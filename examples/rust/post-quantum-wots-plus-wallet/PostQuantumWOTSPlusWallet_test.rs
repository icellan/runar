runar::native_contract! {
    #[path = "PostQuantumWOTSPlusWallet.runar.rs"]
    mod contract;
}

use contract::*;
use runar::prelude::{hash160, sha256, wots_plus_keygen, wots_plus_sign, WotsPlusKeyPair, ALICE};

fn key() -> WotsPlusKeyPair {
    let mut ots = [0u8; 20];
    ots[19] = 3; // OTS address type 0, leaf 3
    let mut lt = [0u8; 20];
    lt[15] = 1; // L-tree address type 1
    lt[19] = 3;
    wots_plus_keygen(&[0x42u8; 32], &[0x13u8; 32], &ots, &lt)
}

fn wallet(kp: &WotsPlusKeyPair) -> PostQuantumWOTSPlusWallet {
    PostQuantumWOTSPlusWallet {
        ecdsa_pub_key_hash: hash160(&ALICE.pub_key.to_vec()),
        wots_pub_key_hash: sha256(&kp.pub_key),
    }
}

#[test]
fn test_spend() {
    let kp = key();
    let ecdsa_sig = ALICE.sign_test_message();
    let wots_sig = wots_plus_sign(&sha256(&ecdsa_sig), &kp);
    wallet(&kp).spend(&wots_sig, &kp.pub_key, &ecdsa_sig, &ALICE.pub_key.to_vec());
}

#[test]
#[should_panic]
fn test_spend_tampered_wots_plus() {
    let kp = key();
    let ecdsa_sig = ALICE.sign_test_message();
    let mut wots_sig = wots_plus_sign(&sha256(&ecdsa_sig), &kp);
    wots_sig[100] ^= 0xff;
    wallet(&kp).spend(&wots_sig, &kp.pub_key, &ecdsa_sig, &ALICE.pub_key.to_vec());
}

#[test]
#[should_panic]
fn test_spend_wrong_digest() {
    let kp = key();
    let ecdsa_sig = ALICE.sign_test_message();
    let wots_sig = wots_plus_sign(&[0x77u8; 32], &kp);
    wallet(&kp).spend(&wots_sig, &kp.pub_key, &ecdsa_sig, &ALICE.pub_key.to_vec());
}

#[test]
fn test_compile() {
    runar::compile_check(
        include_str!("PostQuantumWOTSPlusWallet.runar.rs"),
        "PostQuantumWOTSPlusWallet.runar.rs",
    )
    .unwrap();
}
