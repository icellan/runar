//! MessageBoard integration test — stateful contract with addDataOutput
//! emitting per-message OP_RETURN payloads alongside state transitions.
//!
//! Mirrors `integration/ts/message-board.test.ts` and uses the shared
//! `examples/ts/message-board/MessageBoard.runar.ts` reference contract.
//! Compile + script-shape checks run by default; deploy + call cycle is
//! gated on the `regtest` feature.

use crate::helpers::*;
use runar_lang::sdk::{DeployOptions, RunarContract, SdkValue};

const SOURCE_PATH: &str = "examples/ts/message-board/MessageBoard.runar.ts";

#[test]
fn test_message_board_compiles() {
    let artifact = compile_contract(SOURCE_PATH);
    assert_eq!(artifact.contract_name, "MessageBoard");
    assert!(!artifact.script.is_empty());
}

#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_message_board_deploy_and_post() {
    skip_if_no_node();

    let artifact = compile_contract(SOURCE_PATH);

    let mut provider = create_provider();
    let (signer, wallet) = create_funded_wallet(&mut provider);

    // Inspect the constructor params to construct deploy args.
    // MessageBoard typically takes a counter or root; pass conservative
    // defaults that match the reference example.
    let constructor_args: Vec<SdkValue> = artifact
        .abi
        .constructor
        .params
        .iter()
        .map(|p| match p.param_type.as_str() {
            "bigint" => SdkValue::Int(0),
            // Fixed-width types get their declared width: the SDK refuses a
            // wrong-width PubKey / Addr (N-045). The owner is the funded
            // wallet's key, as in the other tiers' message-board tests.
            "PubKey" => SdkValue::Bytes(wallet.pub_key_hex.clone()),
            "Addr" => SdkValue::Bytes("00".repeat(20)),
            "ByteString" | "Sig" => SdkValue::Bytes("00".repeat(32)),
            "boolean" => SdkValue::Bool(false),
            _ => SdkValue::Bytes("".to_string()),
        })
        .collect();

    let mut contract = RunarContract::new(artifact.clone(), constructor_args);

    let (deploy_txid, _tx) = contract
        .deploy(&mut provider, &*signer, &DeployOptions {
            satoshis: 20_000,
            change_address: None,
            ..Default::default()
        })
        .expect("deploy failed");
    assert!(!deploy_txid.is_empty());
    assert_eq!(deploy_txid.len(), 64);

    // F-0012: this test stopped here, so despite its name nothing was posted.
    // post(newMessage) spends the UTXO; the node runs the state-continuation
    // check. The message is then read back out of the output script the node
    // accepted, not from the SDK's predicted state.
    let (post_txid, _tx) = contract
        .call(
            "post",
            &[SdkValue::Bytes("48656c6c6f".to_string())],
            &mut provider,
            &*signer,
            None,
        )
        .expect("call post failed");
    assert_eq!(post_txid.len(), 64);

    let utxo = contract.get_utxo().expect("contract has no UTXO after post");
    let state = read_on_chain_state(&provider, &artifact, utxo);
    match state.get("message") {
        Some(SdkValue::Bytes(m)) => assert_eq!(m, "48656c6c6f", "on-chain message"),
        other => panic!("on-chain state has no ByteString 'message': {:?}", other),
    }
}
