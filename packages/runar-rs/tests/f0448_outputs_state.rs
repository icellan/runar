//! F-0448 (CL-BUG-292): a call with `CallOptions.outputs` tracked outputs[0] as
//! the next contract UTXO but left the tracked state at its pre-call value, so
//! the next call was built from a state the chain is no longer at.
//!
//! Proves: after such a call the state is outputs[0]'s, and a follow-up call
//! without options builds the successor of that state; `prepare_call` alone
//! leaves the state unchanged.
//! Does NOT prove: that a node accepts the transactions, that the caller's
//! outputs match what the method emits, or anything for an artifact without ANF.

use std::collections::HashMap;

use bsv::transaction::Transaction;
use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::{OutputSpec, RunarArtifact, TransactionData};
use runar_lang::sdk::{
    CallOptions, DeployOptions, LocalSigner, MockProvider, Provider, RunarContract, SdkValue, Signer, Utxo,
};
use serde_json::Value;

const SRC: &str = r#"
class Splitter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public split() {
    this.addOutput(1000n, this.count + 1n);
    this.addOutput(1000n, this.count + 100n);
  }
  public inc() { this.count = this.count + 1n; }
}
"#;

fn output(count: i64) -> OutputSpec {
    OutputSpec { satoshis: 1000, state: HashMap::from([("count".to_string(), SdkValue::Int(count))]) }
}

#[test]
fn f0448_state_follows_the_first_output() {
    let compiled = runar_compiler_rust::compile_from_source_str(SRC, Some("Splitter.runar.ts"))
        .expect("Splitter compiles");
    let artifact: RunarArtifact =
        serde_json::from_str(&serde_json::to_string(&compiled).unwrap()).expect("artifact");
    let signer =
        LocalSigner::new("0000000000000000000000000000000000000000000000000000000000000003").unwrap();
    let address = signer.get_address().unwrap();
    let mut provider = MockProvider::testnet();
    for txid in ["aa", "bb", "cc"] {
        provider.add_utxo(&address, Utxo {
            txid: txid.repeat(32),
            output_index: 0,
            satoshis: 500_000,
            script: build_p2pkh_script(&address),
        });
    }
    let mut contract = RunarContract::new(artifact, vec![SdkValue::Int(5)]);
    contract
        .deploy(&mut provider, &signer, &DeployOptions { satoshis: 5000, ..Default::default() })
        .expect("deploy");
    let options = CallOptions { outputs: Some(vec![output(6), output(105)]), ..Default::default() };

    contract.prepare_call("split", &[], &mut provider, &signer, Some(&options)).expect("prepare");
    assert_eq!(contract.state().get("count"), Some(&SdkValue::Int(5)));

    contract.call("split", &[], &mut provider, &signer, Some(&options)).expect("split");
    assert_eq!(contract.state().get("count"), Some(&SdkValue::Int(6)));

    contract.call("inc", &[], &mut provider, &signer, None).expect("inc");
    assert_eq!(contract.state().get("count"), Some(&SdkValue::Int(7)));
}

fn utxo_of(v: &Value) -> Utxo {
    Utxo {
        txid: v["txid"].as_str().unwrap().to_string(),
        output_index: v["outputIndex"].as_u64().unwrap() as u32,
        satoshis: v["satoshis"].as_i64().unwrap(),
        script: v["script"].as_str().unwrap().to_string(),
    }
}

/// A provider that returns the real txid of a broadcast, as a node does;
/// MockProvider makes one up, and the second call spends an output of the first.
struct Node(MockProvider);

impl Provider for Node {
    fn broadcast(&mut self, tx: &Transaction) -> Result<String, String> {
        self.0.broadcast(tx)?;
        tx.id().map_err(|e| e.to_string())
    }
    fn get_transaction(&self, txid: &str) -> Result<TransactionData, String> {
        self.0.get_transaction(txid)
    }
    fn get_utxos(&self, address: &str) -> Result<Vec<Utxo>, String> {
        self.0.get_utxos(address)
    }
    fn get_contract_utxo(&self, script_hash: &str) -> Result<Option<Utxo>, String> {
        self.0.get_contract_utxo(script_hash)
    }
    fn get_network(&self) -> &str {
        self.0.get_network()
    }
    fn get_fee_rate(&self) -> Result<i64, String> {
        self.0.get_fee_rate()
    }
    fn get_raw_transaction(&self, txid: &str) -> Result<String, String> {
        self.0.get_raw_transaction(txid)
    }
}

/// conformance/sdk-call/outputs-then-call.json, shared by all seven SDKs and
/// stamped by the TS SDK, whose MockProvider ran the scripts: the same bytes for
/// a call with `outputs` and for the call after it.
#[test]
fn f0448_matches_the_shared_vector() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/sdk-call/outputs-then-call.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let signer = LocalSigner::new(v["privKeyHex"].as_str().unwrap()).unwrap();
    let specs = v["outputs"].as_array().unwrap();
    assert_eq!(specs.len(), 2);
    assert!(specs.iter().all(|o| o["satoshis"] == 1000));
    let outputs = specs.iter().map(|o| output(o["state"]["count"].as_i64().unwrap())).collect();
    let options = CallOptions { outputs: Some(outputs), ..Default::default() };

    for via_prepare in [false, true] {
        let mut provider = Node(MockProvider::testnet());
        provider.0.add_contract_utxo("contract", utxo_of(&v["contractUtxo"]));
        let artifact: RunarArtifact = serde_json::from_value(v["artifact"].clone()).unwrap();
        let mut c = RunarContract::from_utxo(artifact, &utxo_of(&v["contractUtxo"])).unwrap();
        for (i, (method, options, count)) in [("split", Some(&options), 6), ("inc", None, 7)].into_iter().enumerate() {
            let want = &v[method];
            if i == 1 {
                provider.0.add_utxo(&signer.get_address().unwrap(), utxo_of(&v["fundingUtxo"]));
            }
            if via_prepare {
                let prepared = c.prepare_call(method, &[], &mut provider, &signer, options).unwrap();
                assert_eq!(prepared.tx_hex, want["preparedTxHex"].as_str().unwrap(), "{method}");
                assert_eq!(prepared.sighash, want["sighash"].as_str().unwrap(), "{method}");
                c.finalize_call(&prepared, &HashMap::new(), &mut provider).unwrap();
            } else {
                c.call(method, &[], &mut provider, &signer, options).unwrap();
            }
            let sent = provider.0.get_broadcasted_txs();
            assert_eq!(sent.len(), i + 1);
            assert_eq!(sent[i], want["broadcastTxHex"].as_str().unwrap(), "{method}, prepare {via_prepare}");
            assert_eq!(c.state().get("count"), Some(&SdkValue::Int(count)));
        }
    }
}
