//! F-0463: `SdkValue::Auto` in `additional_contract_input_args`. The SDK signs
//! a Sig slot for each contract input and fills an Auto PubKey with the
//! signer's key, not with another param.
//!
//! Vector: conformance/sdk-call/merge-null-args.json, shared by all seven SDKs
//! and stamped by the TS SDK, whose MockProvider ran the scripts.
//!
//! Proves: Rust builds the same prepared and broadcast bytes as TS, through
//! `call` and through `prepare_call` + `finalize_call`. Does not prove:
//! acceptance by a node, nor an Auto per-input Sig or PubKey in a slot the
//! primary args set.

use std::collections::HashMap;

use runar_lang::sdk::types::RunarArtifact;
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

fn args_of(v: &Value) -> Vec<SdkValue> {
    let list = v.as_array().unwrap();
    list.iter().map(|a| a.as_str().map_or(SdkValue::Auto, |s| SdkValue::Bytes(s.to_string()))).collect()
}

fn setup(v: &Value) -> (RunarContract, MockProvider, LocalSigner, CallOptions) {
    let artifact: RunarArtifact = serde_json::from_value(v["artifact"].clone()).unwrap();
    let signer = LocalSigner::new(v["privKeyHex"].as_str().unwrap()).unwrap();
    let (primary, extra) = (utxo_of(&v["contractUtxo"]), utxo_of(&v["extraContractUtxo"]));
    let mut provider = MockProvider::testnet();
    provider.add_utxo(&signer.get_address().unwrap(), utxo_of(&v["fundingUtxo"]));
    provider.add_contract_utxo("primary", primary.clone());
    provider.add_contract_utxo("extra", extra.clone());
    let options = CallOptions {
        additional_contract_inputs: Some(vec![extra]),
        additional_contract_input_args: Some(vec![args_of(&v["extraArgs"])]),
        new_state: Some(HashMap::from([("count".to_string(), SdkValue::Int(1))])),
        ..Default::default()
    };
    (RunarContract::from_utxo(artifact, &primary).unwrap(), provider, signer, options)
}

#[test]
fn f0463_matches_the_shared_vector() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/sdk-call/merge-null-args.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let method = v["method"].as_str().unwrap();
    let args = args_of(&v["args"]);
    let broadcast = [text(&v["broadcastTxHex"])];

    let (mut c, mut provider, signer, options) = setup(&v);
    c.call(method, &args, &mut provider, &signer, Some(&options)).unwrap();
    assert_eq!(provider.get_broadcasted_txs(), &broadcast, "call");

    let (mut c, mut provider, signer, options) = setup(&v);
    let prepared = c.prepare_call(method, &args, &mut provider, &signer, Some(&options)).unwrap();
    assert_eq!(prepared.tx_hex, text(&v["preparedTxHex"]));
    assert_eq!(prepared.sighash, text(&v["sighash"]));
    c.finalize_call(&prepared, &HashMap::from([(1, text(&v["signature"]))]), &mut provider).unwrap();
    assert_eq!(provider.get_broadcasted_txs(), &broadcast, "finalize_call");
}
