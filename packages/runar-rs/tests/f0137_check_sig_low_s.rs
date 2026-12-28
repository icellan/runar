//! F-0137: the shared low-S vectors of the checkSig builtin.
//!
//! This tier already refused a high S (k256's `verify` does); the replay pins
//! it, with both sides of the (n-1)/2 bound. Every vector solves the ECDSA
//! equation, so only the low-S rule can refuse one. Does not touch the signed
//! envelope, which accepts a high S on purpose.

use runar_lang::prelude::{check_multi_sig, check_sig};

fn unhex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn check_sig_low_s_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/sdk-der/low-s-vectors.json");
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(!vectors.is_empty());
    for v in vectors {
        let ok = v["ok"].as_bool().unwrap();
        let sig = unhex(&v["sig"]);
        let pk = unhex(&v["pubkey"]);
        let mut with_sighash = sig.clone();
        with_sighash.push(0x41);
        assert_eq!(check_sig(&sig, &pk), ok, "{}", v["id"]);
        assert_eq!(check_sig(&with_sighash, &pk), ok, "{} with a sighash byte", v["id"]);
        assert_eq!(check_multi_sig(&[&sig], &[&pk]), ok, "{} in check_multi_sig", v["id"]);
    }
}
