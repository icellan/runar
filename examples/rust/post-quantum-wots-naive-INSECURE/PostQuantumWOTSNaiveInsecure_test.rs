// PostQuantumWOTSNaiveInsecure.runar.rs is a pedagogical artifact that
// shows the broken pattern of verifying a free post-quantum signature
// against a free message — anyone observing one valid spend can reuse the
// (msg, sig) pair (or substitute any other (msg, sig) they have) and the
// script still verifies. The correct hybrid pattern lives in
// examples/rust/post-quantum-wallet.
//
// verify_wots in the SDK prelude is a REAL WOTS+ verifier (not a mock that
// returns true), so the native tests below are genuine accept and reject rows:
// a valid (msg, sig) is accepted, a tampered signature and a signature over a
// different message are refused. The "anyone can replay one observed pair"
// flaw itself only manifests on-chain, where the spender picks msg freely; the
// rows here pin that the verifier is not vacuous. The Rúnar frontend is also
// exercised directly via compile_check.

runar::native_contract! {
    #[path = "PostQuantumWOTSNaiveInsecure.runar.rs"]
    mod contract;
}

use contract::*;
use runar::prelude::{wots_keygen, wots_sign};

fn fixture() -> (PostQuantumWOTSNaiveInsecure, Vec<u8>, Vec<u8>) {
    let seed = [0x42u8; 32];
    let pub_seed = [0x13u8; 32];
    let kp = wots_keygen(Some(&seed), Some(&pub_seed));
    let msg = b"naive wots spend".to_vec();
    let sig = wots_sign(&msg, &kp.sk, &kp.pub_seed);
    (PostQuantumWOTSNaiveInsecure { pubkey: kp.pk.clone() }, msg, sig)
}

/// Run `f` and return the panic text, or None if it did not panic.
fn panic_text(f: impl FnOnce() + std::panic::UnwindSafe) -> Option<String> {
    let err = std::panic::catch_unwind(f).err()?;
    Some(
        err.downcast_ref::<String>()
            .cloned()
            .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default(),
    )
}

#[test]
fn test_spend_accepts_a_valid_signature() {
    let (c, msg, sig) = fixture();
    c.spend(&msg, &sig);
}

#[test]
fn test_spend_rejects_a_tampered_signature() {
    let (c, msg, mut sig) = fixture();
    let last = sig.len() - 1;
    sig[last] ^= 0xff;
    let text = panic_text(|| c.spend(&msg, &sig)).expect("tampered signature was ACCEPTED");
    assert!(text.contains("verify_wots"), "expected the verify_wots assertion, got: {text:?}");
}

#[test]
fn test_spend_rejects_a_signature_over_a_different_message() {
    let (c, _msg, sig) = fixture();
    let other = b"a different message".to_vec();
    let text = panic_text(|| c.spend(&other, &sig)).expect("signature over a different message was ACCEPTED");
    assert!(text.contains("verify_wots"), "expected the verify_wots assertion, got: {text:?}");
}

#[test]
fn test_compile() {
    runar::compile_check(
        include_str!("PostQuantumWOTSNaiveInsecure.runar.rs"),
        "PostQuantumWOTSNaiveInsecure.runar.rs",
    )
    .unwrap();
}
