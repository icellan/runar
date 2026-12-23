//! F-0262: a method of a contract WITHOUT mutable state whose ABI carries a
//! SigHashPreimage param. The SDK, not the caller, fills it, and pushes the
//! method selector after it.
//!
//! Vector: conformance/sdk-call/preimage-param-call.json, shared by all seven
//! SDKs and stamped by the TS SDK, whose MockProvider ran the scripts.
//!
//! Proves: Rust builds the same prepared and broadcast bytes as TS, through
//! `call` and through `prepare_call` + `finalize_call`, and clears the tracked
//! UTXO. Does not prove: acceptance by a node.

use std::collections::HashMap;

use runar_lang::sdk::types::{RunarArtifact, TerminalOutput};
use runar_lang::sdk::{CallOptions, LocalSigner, MockProvider, RunarContract, SdkValue, Signer, Utxo};
use serde_json::Value;

fn text(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

fn utxo_of(v: &Value) -> Utxo {
    Utxo {
        txid: text(&v["txid"]),
        output_index: v["outputIndex"].as_u64().unwrap() as u32,
        satoshis: v["satoshis"].as_i64().unwrap(),
        script: text(&v["script"]),
    }
}

fn setup(vector: &Value, case: &Value) -> (RunarContract, MockProvider, LocalSigner) {
    let entry = &vector["contracts"][case["contract"].as_str().unwrap()];
    let artifact: RunarArtifact = serde_json::from_value(entry["artifact"].clone()).unwrap();
    let signer = LocalSigner::new(vector["privKeyHex"].as_str().unwrap()).unwrap();
    let utxo = utxo_of(&entry["contractUtxo"]);
    let mut provider = MockProvider::testnet();
    provider.add_contract_utxo("x", utxo.clone());
    if case["funded"].as_bool().unwrap() {
        provider.add_utxo(&signer.get_address().unwrap(), utxo_of(&vector["fundingUtxo"]));
    }
    (RunarContract::from_utxo(artifact, &utxo).unwrap(), provider, signer)
}

#[test]
fn f0262_matches_the_shared_vector() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/sdk-call/preimage-param-call.json");
    let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vector["cases"].as_object().unwrap();
    assert_eq!(cases.len(), 3);
    for (name, case) in cases {
        let method = case["method"].as_str().unwrap();
        let args: Vec<SdkValue> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_i64().map_or(SdkValue::Auto, SdkValue::Int))
            .collect();
        let options = case["terminalOutputs"].as_array().map(|outs| CallOptions {
            terminal_outputs: Some(
                outs.iter()
                    .map(|o| TerminalOutput {
                        script_hex: text(&o["scriptHex"]),
                        satoshis: o["satoshis"].as_i64().unwrap(),
                    })
                    .collect(),
            ),
            ..Default::default()
        });
        let broadcast = [text(&case["broadcastTxHex"])];

        let (mut c, mut provider, signer) = setup(&vector, case);
        c.call(method, &args, &mut provider, &signer, options.as_ref()).unwrap();
        assert_eq!(provider.get_broadcasted_txs(), &broadcast, "{name}: call");
        assert!(c.get_utxo().is_none(), "{name}");

        let (mut c, mut provider, signer) = setup(&vector, case);
        let prepared = c.prepare_call(method, &args, &mut provider, &signer, options.as_ref()).unwrap();
        assert_eq!(prepared.tx_hex, text(&case["preparedTxHex"]), "{name}");
        // covenantSpend: `sighash` is not the digest CovenantVault checks, see
        // the vector's notes.
        if name != "covenantSpend" {
            assert_eq!(prepared.sighash, text(&case["sighash"]), "{name}");
        }
        let signatures = HashMap::from([(0, text(&case["signature"]))]);
        c.finalize_call(&prepared, &signatures, &mut provider).unwrap();
        assert_eq!(provider.get_broadcasted_txs(), &broadcast, "{name}: finalize_call");
        assert!(c.get_utxo().is_none(), "{name}");
    }
}
