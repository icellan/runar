//! F-0204 / F-0250: the artifact's `scriptCodeParams` says which part of the
//! locking script each Sig and SigHashPreimage param is checked against.
//!
//! Vector: conformance/sdk-call/script-code-params.json, shared by all seven
//! SDKs and stamped by the TS SDK; @bsv/sdk Spend accepts every input.
//!
//! Proves: Rust builds the same prepared tx, sighash and broadcast tx as TS,
//! through `call` and through `prepare_call` + `finalize_call`; refuses with the
//! same text, broadcasting nothing, when no single digest covers the params;
//! still returns the old sighash for an artifact without the field; and behaves
//! as before the field for a method whose script part depends on the branch
//! taken. With Sigs on exclusive paths that cover different parts, `call` signs
//! each over its own part and `prepare_call` returns the digest from before the
//! field. Does not prove: acceptance by a node.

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

fn setup(vector: &Value, case: &Value, with_field: bool) -> (RunarContract, MockProvider, LocalSigner) {
    let entry = &vector["contracts"][case["contract"].as_str().unwrap()];
    let mut artifact: RunarArtifact = serde_json::from_value(entry["artifact"].clone()).unwrap();
    if !with_field {
        artifact.script_code_params = None;
    }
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
fn f0204_matches_the_shared_vector() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/sdk-call/script-code-params.json");
    let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vector["cases"].as_object().unwrap();
    assert_eq!(cases.len(), 39);
    for (name, case) in cases {
        let method = case["method"].as_str().unwrap();
        let args: Vec<SdkValue> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| match a {
                Value::Null => SdkValue::Auto,
                Value::String(hex) => SdkValue::Bytes(hex.clone()),
                _ => SdkValue::Int(a.as_i64().unwrap()),
            })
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

        let (mut c, mut provider, signer) = setup(&vector, case, true);
        let called = c.call(method, &args, &mut provider, &signer, options.as_ref());
        let (mut c2, mut provider2, signer2) = setup(&vector, case, true);
        let prepared = c2.prepare_call(method, &args, &mut provider2, &signer2, options.as_ref());

        if let Some(refused) = case["refused"].as_str() {
            assert_eq!(called.err().as_deref(), Some(refused), "{name}: call");
            assert_eq!(prepared.err().as_deref(), Some(refused), "{name}: prepare_call");
            assert!(provider.get_broadcasted_txs().is_empty(), "{name}");
            assert!(provider2.get_broadcasted_txs().is_empty(), "{name}");
            if name == "bothSides" {
                // Signatures passed by the caller need no single digest.
                let (mut c, mut provider, signer) = setup(&vector, case, true);
                let sig = SdkValue::Bytes(format!("30{}", "00".repeat(71)));
                let args = [sig.clone(), sig, SdkValue::Auto];
                c.prepare_call(method, &args, &mut provider, &signer, options.as_ref()).unwrap();
            }
            continue;
        }
        let broadcast = [text(&case["broadcastTxHex"])];
        // A branch-dependent method: `call` signs the whole script and
        // `prepare_call` returns the digest of the part after the separator.
        let accepted = case["accepted"].as_str();
        called.unwrap_or_else(|e| panic!("{name}: call: {e}"));
        let sent = provider.get_broadcasted_txs();
        if accepted == Some("afterSeparator") {
            // The MockProvider reports these inputs as unvalidatable, so a
            // signature the script refuses shows only in the bytes.
            assert_ne!(sent, &broadcast, "{name}: call");
            assert!(sent[0].contains(&text(&case["wholeScript"]["signature"])), "{name}: call");
        } else {
            assert_eq!(sent, &broadcast, "{name}: call");
        }

        let prepared = prepared.unwrap_or_else(|e| panic!("{name}: prepare_call: {e}"));
        assert_eq!(prepared.tx_hex, text(&case["preparedTxHex"]), "{name}");
        let mut signatures = HashMap::new();
        for &i in &prepared.sig_indices {
            let returned = if accepted.is_some() { &case["afterSeparator"] } else { case };
            assert_eq!(prepared.sighash, text(&returned["sighash"]), "{name}");
            let right = accepted.map_or(case, |part| &case[part]);
            let own = case["perSig"].as_array().map(|sigs| sigs.iter().find(|s| s["arg"] == i).unwrap());
            signatures.insert(i, text(&own.unwrap_or(right)["signature"]));
        }
        c2.finalize_call(&prepared, &signatures, &mut provider2).unwrap();
        assert_eq!(provider2.get_broadcasted_txs(), &broadcast, "{name}: finalize_call");

        if let Some(legacy) = case["legacySighash"].as_str() {
            let (mut old, mut provider, signer) = setup(&vector, case, false);
            let prepared = old.prepare_call(method, &args, &mut provider, &signer, options.as_ref()).unwrap();
            assert_eq!(prepared.sighash, legacy, "{name}: artifact without the field");
            if name.starts_with("sigFirst") {
                // The spend that worked before the field still goes out as it was.
                let (mut old, mut provider, signer) = setup(&vector, case, false);
                old.call(method, &args, &mut provider, &signer, options.as_ref()).unwrap();
                assert_eq!(provider.get_broadcasted_txs(), &broadcast, "{name}: call without the field");
            }
        }
    }
}
