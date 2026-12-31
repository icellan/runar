//! BLAKE3 integration test — stateless contract testing blake3Compress and
//! blake3Hash.
//!
//! Compiles the inline BLAKE3Test contract and verifies:
//!   - The compiled artifact has a non-trivial script size (BLAKE3 inlines
//!     compression so the script is ~11 KB).
//!   - With the `regtest` feature, deploy + spend on a real BSV regtest node.
//!
//! Mirrors `integration/ts/blake3.test.ts` and the matching Go integration
//! test pattern.

use crate::helpers::*;
use runar_lang::sdk::{DeployOptions, RunarContract, SdkValue};

/// The BLAKE3 IV as a chaining value: eight 32-bit words, each little-endian
/// (0x6a09e667 -> 67 e6 09 6a). F-0012: this constant used to be the
/// big-endian word dump, which after BUG-101 is not the IV but a byte-swapped
/// chaining value, and nothing used it.
const BLAKE3_IV_HEX: &str =
    "67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b";

/// Standard BLAKE3 hash of the 64 bytes 0x00..=0x3f (the input the official
/// test vectors use at input_len = 64). The literal is pinned, not derived
/// from this repo's compiler; examples/ts/blake3 cross-checks it against a
/// reference tied to the official empty-string KAT. A 64-byte message is
/// exactly one block, so its hash is
/// one compression of the IV with block_len = 64 and CHUNK_START | CHUNK_END |
/// ROOT, which is what `blake3Compress(IV, block)` computes.
const KAT_BLOCK_HEX: &str =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
     202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
const KAT_HASH_HEX: &str =
    "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98";

fn blake3_test_source() -> &'static str {
    r#"
import { SmartContract, assert, blake3Compress, blake3Hash } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class Blake3Verify extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public verifyCompress(chainingValue: ByteString, block: ByteString) {
    const result = blake3Compress(chainingValue, block);
    assert(result === this.expected);
  }

  public verifyHash(message: ByteString) {
    const result = blake3Hash(message);
    assert(result === this.expected);
  }
}
"#
}

#[test]
fn test_blake3_compile() {
    let artifact = compile_source(blake3_test_source(), "Blake3Verify.runar.ts");
    assert_eq!(artifact.contract_name, "Blake3Verify");
    assert!(!artifact.script.is_empty());
}

#[test]
fn test_blake3_script_size_in_expected_range() {
    let artifact = compile_source(blake3_test_source(), "Blake3Verify.runar.ts");
    let script_bytes = artifact.script.len() / 2;
    // BLAKE3 compression inlined: expect ~10-15 KB.
    assert!(
        script_bytes > 5_000,
        "BLAKE3 script too small: {} bytes",
        script_bytes
    );
    assert!(
        script_bytes < 50_000,
        "BLAKE3 script too large: {} bytes",
        script_bytes
    );
}

#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_blake3_deploy_and_call_compress() {
    skip_if_no_node();

    let artifact = compile_source(blake3_test_source(), "Blake3Verify.runar.ts");

    let mut provider = create_provider();
    let (signer, _wallet) = create_funded_wallet(&mut provider);

    // F-0012: this test used to commit to a placeholder all-zero hash and stop
    // at deploy, so despite its name the node never ran the BLAKE3 script.
    // It now commits to a pinned standard BLAKE3 hash and spends.
    let mut contract = RunarContract::new(
        artifact,
        vec![SdkValue::Bytes(KAT_HASH_HEX.to_string())],
    );

    let (deploy_txid, _tx) = contract
        .deploy(&mut provider, &*signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            ..Default::default()
        })
        .expect("blake3 deploy failed");
    assert!(!deploy_txid.is_empty());
    assert_eq!(deploy_txid.len(), 64);

    // The node executes blake3Compress(IV, block) and compares it with the
    // pinned hash. Proves the compiled compression matches BLAKE3 for this
    // one vector on a real node; it is one vector, not a KAT sweep.
    let (call_txid, _tx) = contract
        .call(
            "verifyCompress",
            &[
                SdkValue::Bytes(BLAKE3_IV_HEX.to_string()),
                SdkValue::Bytes(KAT_BLOCK_HEX.to_string()),
            ],
            &mut provider,
            &*signer,
            None,
        )
        .expect("blake3 verifyCompress call failed");
    assert_eq!(call_txid.len(), 64);
}

/// Control for the test above: the same spend against a commitment one bit off
/// the pinned hash must be refused by the node, so the acceptance is not a
/// script that accepts anything.
#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_blake3_call_compress_wrong_hash_rejected() {
    skip_if_no_node();

    let artifact = compile_source(blake3_test_source(), "Blake3Verify.runar.ts");

    let mut provider = create_provider();
    let (signer, _wallet) = create_funded_wallet(&mut provider);

    let mut wrong = KAT_HASH_HEX.to_string();
    wrong.replace_range(0..2, "4f");
    // The input is fixed at deploy, so each spend deploys its own contract.
    let deploy = |provider: &mut LoggingRPCProvider, value: String| {
        let mut contract = RunarContract::new(artifact.clone(), vec![SdkValue::Bytes(value)]);
        contract
            .deploy(provider, &*signer, &DeployOptions {
                satoshis: 50_000,
                change_address: None,
                ..Default::default()
            })
            .expect("deploy failed");
        contract
    };
    assert_only_change_rejected_deployed(&mut provider, wrong, KAT_HASH_HEX.to_string(), deploy, |provider, mut contract| {
        contract.call(
            "verifyCompress",
            &[
                SdkValue::Bytes(BLAKE3_IV_HEX.to_string()),
                SdkValue::Bytes(KAT_BLOCK_HEX.to_string()),
            ],
            provider,
            &*signer,
            None,
        )
    });
}

#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_blake3_iv_constant_is_correct_length() {
    // Sanity check the IV constant length used by callers (32 bytes hex = 64 chars).
    assert_eq!(BLAKE3_IV_HEX.len(), 64);
}
