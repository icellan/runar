//! F-0072: with `funding_signer` set, the funding coins are looked up at the
//! funding signer's address, and the caller must say where the change goes. The
//! SDK used to look at the method signer's address and pay the change there.

use std::path::Path;
use std::sync::Arc;

use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::{FundingSigner, RunarArtifact, TerminalOutput};
use runar_lang::sdk::{CallOptions, DeployOptions, LocalSigner, MockProvider, RunarContract, SdkValue, Utxo};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// sha256 of the call built from stateful-merge-prepared.json; the same in all seven SDKs.
const CALL_TX_SHA256: &str = "db87197026cc62f302436b450d691ff520e0419d8ffb680c9c1e772f6cf9e3bf";
const NO_CHANGE: &str = "funding_signer is set without change_address";

fn load(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/sdk-call").join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn text(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

fn utxo(v: &Value) -> Utxo {
    Utxo {
        txid: text(&v["txid"]),
        output_index: v["outputIndex"].as_u64().unwrap() as u32,
        satoshis: v["satoshis"].as_i64().unwrap(),
        script: text(&v["script"]),
    }
}

struct Env {
    provider: MockProvider,
    signer: LocalSigner,
    funder: FundingSigner,
    other: String,
    guard: Value,
    base: Value,
}

/// The method signer and the funding signer each own one coin.
fn setup() -> Env {
    let guard = load("n426-change-address-guard.json");
    let base = load("stateful-merge-prepared.json");
    let other = text(&guard["otherAddress"]);
    let mut provider = MockProvider::testnet();
    provider.add_utxo(&text(&guard["ownAddress"]), utxo(&base["fundingUtxo"]));
    provider.add_utxo(&other, Utxo { txid: "cd".repeat(32), output_index: 1, satoshis: 90_000, script: build_p2pkh_script(&other) });
    Env {
        provider,
        signer: LocalSigner::new(&text(&base["privKeyHex"])).unwrap(),
        funder: FundingSigner(Arc::new(LocalSigner::new(&text(&guard["otherPrivKeyHex"])).unwrap())),
        other,
        guard,
        base,
    }
}

fn trivial() -> RunarArtifact {
    serde_json::from_value(serde_json::json!({
        "version": "runar-v0.1.0", "contractName": "Trivial", "script": "51",
        "abi": { "constructor": { "params": [] }, "methods": [{ "name": "spend", "params": [], "isPublic": true }] },
    }))
    .unwrap()
}

fn assert_refused<T>(r: Result<T, String>, want: &str) {
    let err = r.err().expect("must refuse");
    assert!(err.contains(want), "err = {err:?}, want it to contain {want:?}");
}

#[test]
fn deploy_spends_the_funder_coin_and_refuses_without_change_address() {
    let mut e = setup();
    let mut contract = RunarContract::new(trivial(), vec![]);
    let mut opts = DeployOptions { satoshis: 1_000, funding_signer: Some(e.funder.clone()), ..Default::default() };
    for missing in [None, Some(String::new())] {
        opts.change_address = missing;
        assert_refused(contract.deploy(&mut e.provider, &e.signer, &opts), NO_CHANGE);
    }
    assert!(e.provider.get_broadcasted_txs().is_empty());
    opts.change_address = Some(e.other.clone());
    contract.deploy(&mut e.provider, &e.signer, &opts).unwrap();
    let tx = &e.provider.get_broadcasted_txs()[0];
    assert!(tx.contains(&"cd".repeat(32)) && tx.contains(&build_p2pkh_script(&e.other)), "{tx}");
}

#[test]
fn stateless_call_does_the_same_and_terminal_outputs_needs_no_address() {
    let mut e = setup();
    let cu = Utxo { txid: "c3".repeat(32), output_index: 0, satoshis: 1_000, script: "51".into() };
    let mut contract = RunarContract::from_utxo(trivial(), &cu).unwrap();
    let mut opts = CallOptions { funding_signer: Some(e.funder.clone()), ..Default::default() };
    assert_refused(contract.prepare_call("spend", &[], &mut e.provider, &e.signer, Some(&opts)), NO_CHANGE);
    opts.terminal_outputs = Some(vec![TerminalOutput { script_hex: "51".into(), satoshis: 900 }]);
    contract.prepare_call("spend", &[], &mut e.provider, &e.signer, Some(&opts)).expect("terminal_outputs");
    opts.terminal_outputs = None;
    opts.change_address = Some(e.other.clone());
    let tx = contract.prepare_call("spend", &[], &mut e.provider, &e.signer, Some(&opts)).unwrap().tx_hex;
    assert!(tx.contains(&"cd".repeat(32)) && tx.contains(&build_p2pkh_script(&e.other)), "{tx}");
}

#[test]
fn stateful_call_pays_the_change_to_change_address_in_the_covenant_too() {
    let mut e = setup();
    let cu = utxo(&e.base["contractUtxo"]);
    e.provider.add_contract_utxo(&cu.script.clone(), cu.clone());
    let artifact: RunarArtifact = serde_json::from_value(e.base["artifact"].clone()).unwrap();
    let mut contract = RunarContract::from_utxo(artifact, &cu).unwrap();
    let method = text(&e.base["method"]);
    for (change_address, change_pub_key, want) in [
        (None, None, NO_CHANGE),
        (None, Some(text(&e.guard["otherPubKeyHex"])), NO_CHANGE),
        (Some(e.other.clone()), Some(text(&e.base["pubKeyHex"])), "does not match the change key"),
    ] {
        let opts = CallOptions { funding_signer: Some(e.funder.clone()), change_address, change_pub_key, ..Default::default() };
        assert_refused(contract.call(&method, &[SdkValue::Auto], &mut e.provider, &e.signer, Some(&opts)), want);
    }
    assert!(e.provider.get_broadcasted_txs().is_empty());
    let opts = CallOptions { funding_signer: Some(e.funder.clone()), change_address: Some(e.other.clone()), ..Default::default() };
    contract.call(&method, &[SdkValue::Auto], &mut e.provider, &e.signer, Some(&opts)).unwrap();
    let tx = e.provider.get_broadcasted_txs()[0].clone();
    let raw: Vec<u8> = (0..tx.len()).step_by(2).map(|i| u8::from_str_radix(&tx[i..i + 2], 16).unwrap()).collect();
    let hash: String = Sha256::digest(&raw).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hash, CALL_TX_SHA256);
}
