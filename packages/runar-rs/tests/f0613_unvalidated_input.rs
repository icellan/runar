//! F-0613: public builders and the call path take caller input without checking
//! it. An empty change script made an output anyone can spend, a bad address or
//! an empty UTXO list aborted the caller's process, and a failed signer or a
//! non-hex change key put hash160("") or the hash of altered bytes into
//! `_changePKH`.
//!
//! Proves: each of those inputs is an `Err` from `build_deploy_transaction`,
//! `build_call_transaction`, `extract_constructor_args`, `deploy`, `call` and
//! `prepare_call`, and nothing is broadcast.
//! Does not prove: anything about a live node. `build_p2pkh_script` and
//! `build_p2pkh_script_from_address` still panic on a bad address: they return
//! a `String`, and generated wrappers call them.

use runar_lang::sdk::deployment::build_deploy_transaction;
use runar_lang::sdk::script_utils::{build_p2pkh_script, extract_constructor_args};
use runar_lang::sdk::types::RunarArtifact;
use runar_lang::sdk::{
    build_call_transaction, CallOptions, DeployOptions, LocalSigner, MockProvider, RunarContract, SdkValue, Signer, Utxo,
};
use serde_json::Value;
use std::cell::Cell;
use std::path::Path;

const KEY: &str = "0000000000000000000000000000000000000000000000000000000000000003";

fn change_script() -> String {
    format!("76a914{}88ac", "ff".repeat(20))
}

fn utxo(satoshis: i64) -> Utxo {
    Utxo { txid: "aabbccdd".repeat(8), output_index: 0, satoshis, script: change_script() }
}

fn refused<T>(r: Result<T, String>, want: &str) {
    let err = r.err().unwrap_or_else(|| panic!("accepted; want an error containing {want:?}"));
    assert!(err.contains(want), "err = {err:?}, want it to contain {want:?}");
}

#[test]
fn deploy_builder_refuses_a_change_script_that_is_empty_or_not_hex() {
    for bad in ["", "5", "zz", "é1"] {
        refused(build_deploy_transaction("51", &[utxo(100_000)], 1000, "", bad, None), "change script");
    }
}

#[test]
fn deploy_builder_refuses_scripts_and_txids_that_are_not_hex() {
    refused(build_deploy_transaction("5é", &[utxo(100_000)], 1000, "", &change_script(), None), "locking script");
    let mut u = utxo(100_000);
    u.txid = "abc".into();
    refused(build_deploy_transaction("51", &[u], 1000, "", &change_script(), None), "txid");
}

#[test]
fn deploy_builder_refuses_no_utxos_without_a_panic() {
    refused(build_deploy_transaction("51", &[], 1000, "", &change_script(), None), "no UTXOs provided");
}

#[test]
fn builders_refuse_a_fee_rate_that_is_not_positive() {
    for rate in [0, -1] {
        refused(build_deploy_transaction("51", &[utxo(100_000)], 1000, "", &change_script(), Some(rate)), "invalid fee rate");
        refused(
            build_call_transaction(&utxo(100_000), "51", None, None, None, Some(&change_script()), None, Some(rate)),
            "invalid fee rate",
        );
    }
}

#[test]
fn call_builder_refuses_a_bad_change_target() {
    refused(build_call_transaction(&utxo(100_000), "51", None, None, None, Some(""), None, None), "change script");
    refused(build_call_transaction(&utxo(100_000), "51", None, None, Some("not an address"), None, None, None), "invalid address");
}

fn artifact(arg_type: &str) -> RunarArtifact {
    serde_json::from_value(serde_json::json!({
        "version": "runar-v0.1.0",
        "compilerVersion": "0.1.0",
        "contractName": "F0613",
        "abi": {
            "constructor": { "params": [{ "name": "n", "type": "bigint" }] },
            "methods": [{ "name": "spend", "params": [{ "name": "a", "type": arg_type }], "isPublic": true }]
        },
        "script": "00",
        "asm": "",
        "buildTimestamp": "2026-12-23T00:00:00.000Z",
        "constructorSlots": [{ "paramIndex": 0, "byteOffset": 0 }]
    }))
    .unwrap()
}

#[test]
fn extract_constructor_args_refuses_a_script_that_is_not_hex() {
    for bad in ["é", "0é1", "5", "zz"] {
        refused(extract_constructor_args(&artifact("ByteString"), bad), "hex");
    }
}

fn funded() -> (LocalSigner, MockProvider) {
    let signer = LocalSigner::new(KEY).unwrap();
    let address = signer.get_address().unwrap();
    let mut provider = MockProvider::testnet();
    provider.add_utxo(&address, Utxo { script: build_p2pkh_script(&address), ..utxo(100_000) });
    (signer, provider)
}

#[test]
fn deploy_and_call_refuse_a_bad_change_address() {
    let (signer, mut provider) = funded();
    let mut c = RunarContract::new(artifact("ByteString"), vec![SdkValue::Int(1)]);
    let bad = DeployOptions { satoshis: 1000, change_address: Some("not an address".into()), ..Default::default() };
    refused(c.deploy(&mut provider, &signer, &bad), "invalid address");
    assert_eq!(provider.get_broadcasted_txs().len(), 0);

    let mut c = RunarContract::from_utxo(artifact("ByteString"), &Utxo { script: "51".into(), ..utxo(1000) }).unwrap();
    // P2SH: a script hash, never a P2PKH change target.
    let opts = CallOptions { change_address: Some("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy".into()), ..Default::default() };
    refused(c.call("spend", &[SdkValue::Bytes("ab".into())], &mut provider, &signer, Some(&opts)), "version byte");
    assert_eq!(provider.get_broadcasted_txs().len(), 0);
}

#[test]
fn call_refuses_a_byte_string_method_arg_that_is_not_hex() {
    for (ty, bad) in [("ByteString", "xyz"), ("ByteString", "abc"), ("PubKey", "é"), ("Sig", "sig")] {
        let (signer, mut provider) = funded();
        let mut c = RunarContract::from_utxo(artifact(ty), &Utxo { script: "51".into(), ..utxo(1000) }).unwrap();
        refused(
            c.call("spend", &[SdkValue::Bytes(bad.into())], &mut provider, &signer, None),
            "must be an even-length hex string",
        );
        assert_eq!(provider.get_broadcasted_txs().len(), 0);
    }
}

// --- `_changePKH` on a stateful method (shared n426 / merge vector) ---

/// Fails the first public-key request only, so no later request reports it.
struct NoPubKey(LocalSigner, Cell<bool>);
impl Signer for NoPubKey {
    fn get_public_key(&self) -> Result<String, String> {
        if !self.1.replace(true) {
            return Err("key store locked".into());
        }
        self.0.get_public_key()
    }
    fn get_address(&self) -> Result<String, String> {
        self.0.get_address()
    }
    fn sign(&self, tx: &str, i: usize, sub: &str, sats: i64, flag: Option<u32>) -> Result<String, String> {
        self.0.sign(tx, i, sub, sats, flag)
    }
}

fn prepare_stateful(lock_pub_key: bool, opts: &CallOptions) -> Result<(), String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/sdk-call/stateful-merge-prepared.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let u = |x: &Value| Utxo {
        txid: x["txid"].as_str().unwrap().into(),
        output_index: x["outputIndex"].as_u64().unwrap() as u32,
        satoshis: x["satoshis"].as_i64().unwrap(),
        script: x["script"].as_str().unwrap().into(),
    };
    let signer = LocalSigner::new(v["privKeyHex"].as_str().unwrap()).unwrap();
    let mut provider = MockProvider::testnet();
    provider.add_utxo(&signer.get_address().unwrap(), u(&v["fundingUtxo"]));
    let cu = u(&v["contractUtxo"]);
    provider.add_contract_utxo(&cu.script.clone(), cu.clone());
    let artifact: RunarArtifact = serde_json::from_value(v["artifact"].clone()).unwrap();
    let mut c = RunarContract::from_utxo(artifact, &cu).unwrap();
    let locked = NoPubKey(LocalSigner::new(v["privKeyHex"].as_str().unwrap()).unwrap(), Cell::new(false));
    let s: &dyn Signer = if lock_pub_key { &locked } else { &signer };
    c.prepare_call(v["method"].as_str().unwrap(), &[SdkValue::Auto], &mut provider, s, Some(opts)).map(|_| ())
}

#[test]
fn change_pub_key_must_be_a_public_key_in_hex() {
    for bad in ["", "zz", "abc", "é", "02", &"zz".repeat(33)] {
        let opts = CallOptions { change_pub_key: Some(bad.to_string()), ..Default::default() };
        refused(prepare_stateful(false, &opts), "change public key");
    }
    prepare_stateful(false, &CallOptions::default()).expect("control");
}

#[test]
fn a_signer_that_cannot_give_its_public_key_is_an_error() {
    refused(prepare_stateful(true, &CallOptions::default()), "key store locked");
}
