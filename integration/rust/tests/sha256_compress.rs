//! SHA-256 compress integration test — sha256Compress(state, block) primitive.
//!
//! Mirrors `integration/ts/sha256-compress.test.ts`. Verifies:
//!   - The compiled artifact has a non-trivial script size (SHA-256 compress
//!     is several KB once inlined).
//!   - Under the `regtest` feature the node runs the script: it accepts the right
//!     digest and refuses a wrong one.

use crate::helpers::*;
use runar_lang::sdk::{DeployOptions, RunarContract, SdkValue};

#[test]
fn test_sha256_compress_compile() {
    let artifact = compile_contract(
        "examples/ts/sha256-compress/Sha256CompressTest.runar.ts",
    );
    assert_eq!(artifact.contract_name, "Sha256CompressTest");
    assert!(!artifact.script.is_empty());
}

#[test]
fn test_sha256_compress_script_size() {
    let artifact = compile_contract(
        "examples/ts/sha256-compress/Sha256CompressTest.runar.ts",
    );
    let script_bytes = artifact.script.len() / 2;
    // SHA-256 compress is ~5 KB once inlined.
    assert!(
        script_bytes > 1_000,
        "sha256-compress script too small: {} bytes",
        script_bytes
    );
}

#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_sha256_compress_deploy() {
    skip_if_no_node();

    let artifact = compile_contract(
        "examples/ts/sha256-compress/Sha256CompressTest.runar.ts",
    );

    let mut provider = create_provider();
    let (signer, _wallet) = create_funded_wallet(&mut provider);

    // The contract takes the expected state digest. Use a placeholder:
    // this test exercises deploy success only.
    let expected = "00".repeat(32);
    let mut contract = RunarContract::new(
        artifact,
        vec![SdkValue::Bytes(expected)],
    );

    let (deploy_txid, _tx) = contract
        .deploy(&mut provider, &*signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            ..Default::default()
        })
        .expect("sha256-compress deploy failed");
    assert!(!deploy_txid.is_empty());
    assert_eq!(deploy_txid.len(), 64);
}

/// Compressing the padded block of "abc" from the SHA-256 IV gives SHA-256("abc").
/// The node refuses the call when the committed digest is one bit off and
/// accepts the same call when it is right.
#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_sha256_compress_spend_accepted_wrong_digest_rejected() {
    skip_if_no_node();

    const SHA256_IV: &str = "6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19";
    const ABC_DIGEST: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let artifact = compile_contract("examples/ts/sha256-compress/Sha256CompressTest.runar.ts");

    let mut provider = create_provider();
    let (signer, _wallet) = create_funded_wallet(&mut provider);

    // The input is fixed at deploy, so each spend deploys its own contract.
    let deploy = |provider: &mut LoggingRPCProvider, value: String| {
        let mut contract = RunarContract::new(artifact.clone(), vec![SdkValue::Bytes(value)]);
        contract
            .deploy(provider, &*signer, &DeployOptions { satoshis: 50_000, ..Default::default() })
            .expect("deploy failed");
        contract
    };
    let wrong = ABC_DIGEST.replacen("ba", "bb", 1);
    // "abc" padded per FIPS 180-4 5.1.1 to one block: 0x80, zeros, 64-bit length.
    let block = format!("61626380{}{:016x}", "00".repeat(52), 24);
    let args = [SdkValue::Bytes(SHA256_IV.to_string()), SdkValue::Bytes(block)];
    assert_only_change_rejected_deployed(&mut provider, wrong, ABC_DIGEST.to_string(), deploy, |provider, mut contract| {
        contract.call("verify", &args, provider, &*signer, None)
    });
}
