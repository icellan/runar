//! F-0399: the native NIST verifiers must accept only the public-key encoding
//! the compiled script accepts: SEC1 compressed, coordinate width + 1 bytes,
//! prefix 02 / 03. The script answers false for an uncompressed (04) key, so a
//! native test that passed with one let a deployer commit funds to a hash the
//! script can never spend.
//!
//! Proves: the other SEC1 encodings and malformed keys answer false (no panic)
//! on both curves, while the compressed key still verifies. Does not execute
//! the compiled script.

use runar_lang::p256::{p256_keygen, p256_sign, verify_ecdsa_p256};
use runar_lang::p384::{p384_keygen, p384_sign, verify_ecdsa_p384};

fn rejected_keys(pk: &[u8], compressed: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let w = pk.len() / 2;
    let prefixed = |p: u8, body: &[u8]| [&[p], body].concat();
    let mut keys = vec![
        ("uncompressed 04", prefixed(0x04, pk)),
        ("hybrid 06", prefixed(0x06, pk)),
        ("hybrid 07", prefixed(0x07, pk)),
        ("raw x||y", pk.to_vec()),
        ("empty", Vec::new()),
        ("x >= p", prefixed(0x02, &vec![0xff; w])),
        ("short", compressed[..w].to_vec()),
        ("long", [compressed, &[0x00]].concat()),
    ];
    for p in [0x00, 0x01, 0x04, 0x05, 0x06, 0x07] {
        keys.push(("bad prefix, right length", prefixed(p, &compressed[1..])));
    }
    keys
}

#[test]
fn p256_accepts_only_compressed_keys() {
    let kp = p256_keygen();
    let sig = p256_sign(b"f0399", &kp);
    assert!(verify_ecdsa_p256(b"f0399", &sig, &kp.pk_compressed));
    for (name, key) in rejected_keys(&kp.pk, &kp.pk_compressed) {
        assert!(!verify_ecdsa_p256(b"f0399", &sig, &key), "accepted {name}: {key:02x?}");
    }
}

#[test]
fn p384_accepts_only_compressed_keys() {
    let kp = p384_keygen();
    let sig = p384_sign(b"f0399", &kp);
    assert!(verify_ecdsa_p384(b"f0399", &sig, &kp.pk_compressed));
    for (name, key) in rejected_keys(&kp.pk, &kp.pk_compressed) {
        assert!(!verify_ecdsa_p384(b"f0399", &sig, &key), "accepted {name}: {key:02x?}");
    }
}
