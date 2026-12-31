//! F-1345 (CL-DOC-113): a terminal stateful method (ABI `isTerminal: true`)
//! called WITHOUT `terminal_outputs` must not re-create the contract. Before
//! the fix the SDK put the unchanged contract script and its whole value back
//! at output 0, so a `burn` reported success and burned nothing. Now no
//! continuation is built and the contract value returns to the caller as change.
//!
//! Vector: conformance/sdk-call/terminal-call.json, shared by all seven SDKs and
//! stamped by the TS SDK, whose MockProvider ran the scripts.
//!
//! Proves: the prepared and broadcast bytes of the vector, one change output and a cleared UTXO, refusal of options that
//! describe a continuation, refusal of a spend whose value cannot pay the fee,
//! and that an artifact without the flag keeps its continuation.
//! Does not prove: acceptance by a node.

use std::collections::HashMap;

use runar_lang::sdk::types::{OutputSpec, RunarArtifact, TerminalOutput};
use runar_lang::sdk::{CallOptions, LocalSigner, MockProvider, RunarContract, SdkValue, Signer, Utxo};

const P2PKH: &str = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac";

fn vector() -> serde_json::Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/sdk-call/terminal-call.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn utxo_of(v: &serde_json::Value, satoshis: i64) -> Utxo {
    Utxo {
        txid: v["txid"].as_str().unwrap().to_string(),
        output_index: v["outputIndex"].as_u64().unwrap() as u32,
        satoshis,
        script: v["script"].as_str().unwrap().to_string(),
    }
}

fn setup(satoshis: i64, funded: bool, keep_flag: bool) -> (RunarContract, MockProvider, LocalSigner, String) {
    let v = vector();
    let mut artifact: RunarArtifact = serde_json::from_value(v["artifact"].clone()).unwrap();
    if !keep_flag {
        artifact.abi.methods.iter_mut().find(|m| m.name == "burn").unwrap().is_terminal = None;
    }
    let signer = LocalSigner::new(v["privKeyHex"].as_str().unwrap()).unwrap();
    let utxo = utxo_of(&v["contractUtxo"], satoshis);
    let lock = utxo.script.clone();
    let mut provider = MockProvider::testnet();
    provider.add_contract_utxo("x", utxo.clone());
    if funded {
        provider.add_utxo(&signer.get_address().unwrap(), utxo_of(&v["fundingUtxo"], 50_000));
    }
    (RunarContract::from_utxo(artifact, &utxo).unwrap(), provider, signer, lock)
}

/// The value of the tx's only output, if it has exactly one and that output is
/// the signer's P2PKH: count 01 || 8-byte value || 19 || script || locktime.
fn sole_p2pkh_output(tx_hex: &str) -> Option<i64> {
    let head = tx_hex.strip_suffix("00000000")?.strip_suffix(P2PKH)?.strip_suffix("19")?;
    let (head, value) = head.split_at(head.len() - 16);
    let sats = u64::from_str_radix(value, 16).ok()?.swap_bytes();
    // The last input's sequence, then the output count.
    head.ends_with("ffffffff01").then_some(sats as i64)
}

#[test]
fn f1345_matches_the_shared_vector() {
    for (name, funded) in [("funded", true), ("unfunded", false)] {
        let v = vector();
        let field = |k: &str| v[name][k].as_str().unwrap().to_string();
        let (mut c, mut provider, signer, _) = setup(10_000, funded, true);
        let p = c.prepare_call("burn", &[SdkValue::Auto], &mut provider, &signer, None).unwrap();
        assert_eq!((p.tx_hex.clone(), p.sighash.clone()), (field("preparedTxHex"), field("sighash")), "{name}");

        let (mut c, mut provider, signer, _) = setup(10_000, funded, true);
        c.call("burn", &[SdkValue::Auto], &mut provider, &signer, None).unwrap();
        assert_eq!(provider.get_broadcasted_txs(), &[field("broadcastTxHex")], "{name}");
        assert!(c.get_utxo().is_none(), "{name}");
    }
}

#[test]
fn f1345_terminal_call_returns_the_value_as_change() {
    for funded in [true, false] {
        let (mut c, mut provider, signer, _) = setup(10_000, funded, true);
        c.call("burn", &[SdkValue::Auto], &mut provider, &signer, None).unwrap();
        let change = sole_p2pkh_output(&provider.get_broadcasted_txs()[0])
            .unwrap_or_else(|| panic!("funded={funded}: want exactly one P2PKH output"));
        let fee = 10_000 + if funded { 50_000 } else { 0 } - change;
        assert!((1..1_000).contains(&fee), "funded={funded}: fee {fee}");
        assert!(c.get_utxo().is_none(), "a burned contract must not be tracked");
    }
}

#[test]
fn f1345_refuses_when_the_value_cannot_pay_the_fee() {
    let (mut c, mut provider, signer, _) = setup(1, false, true);
    let err = c.call("burn", &[SdkValue::Auto], &mut provider, &signer, None).unwrap_err();
    assert!(err.contains("insufficient funds"), "{err}");
    assert!(provider.get_broadcasted_txs().is_empty());
    assert!(c.get_utxo().is_some());
}

#[test]
fn f1345_refuses_options_that_describe_a_continuation() {
    let state = || HashMap::from([("data".to_string(), SdkValue::Bytes("aabbcc".into()))]);
    let cases = [
        ("CallOptions.outputs", CallOptions {
            outputs: Some(vec![OutputSpec { satoshis: 1, state: state() }]),
            ..Default::default()
        }),
        ("CallOptions.new_state", CallOptions { new_state: Some(state()), ..Default::default() }),
        ("CallOptions.satoshis", CallOptions { satoshis: Some(7_000), ..Default::default() }),
    ];
    for (name, mut opts) in cases {
        for terminal in [false, true] {
            opts.terminal_outputs =
                terminal.then(|| vec![TerminalOutput { script_hex: P2PKH.to_string(), satoshis: 9_000 }]);
            let (mut c, mut provider, signer, _) = setup(10_000, true, true);
            let err = c.call("burn", &[SdkValue::Auto], &mut provider, &signer, Some(&opts)).unwrap_err();
            assert!(err.contains("'burn' is terminal") && err.contains(name), "{name}: {err}");
            assert!(provider.get_broadcasted_txs().is_empty());
        }
    }
}

#[test]
fn f1345_control_without_the_flag_the_continuation_is_still_built() {
    let (mut c, mut provider, signer, lock) = setup(10_000, true, false);
    c.call("burn", &[SdkValue::Auto], &mut provider, &signer, None).unwrap();
    assert!(sole_p2pkh_output(&provider.get_broadcasted_txs()[0]).is_none());
    let utxo = c.get_utxo().unwrap();
    assert_eq!((utxo.satoshis, &utxo.script), (10_000, &lock));
}
