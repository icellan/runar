//! SLH-DSA (FIPS 205, SPHINCS+) integration test — naive-INSECURE example
//! contract that wires `verifySLHDSA_SHA2_128s` directly without an ECDSA
//! co-signature wrapper.
//!
//! The hybrid ECDSA + SLH-DSA wallet is covered separately by
//! `sphincs_wallet.rs`. This test covers the bare SLH-DSA verification
//! primitive surface — making sure the script compiles, has plausible
//! size for SLH-DSA-SHA2-128s (~188 KB), and on regtest deploys, accepts a
//! valid signature and refuses a tampered one.
//!
//! Mirrors `integration/go/slhdsa_test.go`.

use crate::helpers::*;
use runar_lang::slh_dsa::{slh_keygen, slh_sign, SLH_SHA2_128S};
use runar_lang::sdk::{DeployOptions, RunarContract, SdkValue};

const NAIVE_SOURCE_PATH: &str =
    "examples/ts/post-quantum-slhdsa-naive-INSECURE/PostQuantumSLHDSANaiveInsecure.runar.ts";

#[test]
fn test_slhdsa_naive_compile() {
    let artifact = compile_contract(NAIVE_SOURCE_PATH);
    assert!(!artifact.script.is_empty());
    assert!(!artifact.contract_name.is_empty());
}

#[test]
fn test_slhdsa_naive_script_size() {
    let artifact = compile_contract(NAIVE_SOURCE_PATH);
    let script_bytes = artifact.script.len() / 2;
    // SLH-DSA-SHA2-128s scripts are large (>= ~100 KB).
    assert!(
        script_bytes > 50_000,
        "SLH-DSA naive script too small: {} bytes",
        script_bytes
    );
    assert!(
        script_bytes < 500_000,
        "SLH-DSA naive script too large: {} bytes",
        script_bytes
    );
}

#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_slhdsa_naive_deploy() {
    skip_if_no_node();

    let artifact = compile_contract(NAIVE_SOURCE_PATH);

    let mut provider = create_provider();
    let (signer, _wallet) = create_funded_wallet(&mut provider);

    // Constructor: 32-byte SLH-DSA public key (PK.seed[16] || PK.root[16]).
    // Use a deterministic test key; the spend test below signs with its own.
    let pk = "00000000000000000000000000000000b253ffb61412a32b56e07eb091eef8c0";
    let mut contract = RunarContract::new(
        artifact,
        vec![SdkValue::Bytes(pk.to_string())],
    );

    let (deploy_txid, _tx) = contract
        .deploy(&mut provider, &*signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            ..Default::default()
        })
        .expect("SLH-DSA naive deploy failed");
    assert!(!deploy_txid.is_empty());
    assert_eq!(deploy_txid.len(), 64);
}

/// The node runs the ~188 KB verifier: it refuses a signature with one bit
/// flipped and accepts the honest one over the same message.
#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_slhdsa_naive_spend_accepted_tampered_sig_rejected() {
    skip_if_no_node();

    let kp = slh_keygen(&SLH_SHA2_128S, None);
    let msg = b"runar slh-dsa integration";
    let sig = slh_sign(&SLH_SHA2_128S, msg, &kp.sk);
    let mut tampered = sig.clone();
    tampered[500] ^= 0x01;

    let mut provider = create_provider();
    let (signer, _wallet) = create_funded_wallet(&mut provider);
    let mut contract =
        RunarContract::new(compile_contract(NAIVE_SOURCE_PATH), vec![SdkValue::Bytes(hex_encode(&kp.pk))]);
    contract
        .deploy(&mut provider, &*signer, &DeployOptions { satoshis: 50_000, ..Default::default() })
        .expect("SLH-DSA naive deploy failed");

    assert_only_change_rejected(&mut provider, tampered, sig, |provider, sig| {
        let args = [SdkValue::Bytes(hex_encode(msg)), SdkValue::Bytes(hex_encode(&sig))];
        contract.call("spend", &args, provider, &*signer, None)
    });
}
