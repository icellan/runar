//! F-0448 follow-up: the tracked state of a FixedArray field. A call whose state
//! the interpreter derives left the compiler's scalar names (`grid__0`) in the
//! tracked state next to the grouped `grid`. The next call was computed from
//! those, also when `outputs`, `new_state` or `set_state` had written another
//! grouped value.
//!
//! Proves: after each of these the tracked locking script is output 0's (or that
//! of the value set), and the next call builds on it. Rust matches the shared
//! vector conformance/sdk-call/array-outputs-then-call.json through `call` and
//! through `prepare_call` + `finalize_call`; @bsv/sdk Spend accepts every input
//! of it. Does NOT prove: anything for an artifact without ANF, or acceptance by
//! a node.

use std::collections::HashMap;

use bsv::transaction::Transaction;
use runar_lang::sdk::types::{OutputSpec, RunarArtifact, TransactionData};
use runar_lang::sdk::{CallOptions, LocalSigner, MockProvider, Provider, RunarContract, SdkValue, Signer, Utxo};
use serde_json::Value;

fn utxo_of(v: &Value) -> Utxo {
    Utxo {
        txid: v["txid"].as_str().unwrap().to_string(),
        output_index: v["outputIndex"].as_u64().unwrap() as u32,
        satoshis: v["satoshis"].as_i64().unwrap(),
        script: v["script"].as_str().unwrap().to_string(),
    }
}

/// Returns the real txid of a broadcast, as a node does; MockProvider makes one
/// up, and each call spends an output of the one before.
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

fn grid(elements: [i64; 2]) -> SdkValue {
    SdkValue::Array(elements.into_iter().map(SdkValue::Int).collect())
}

fn state(elements: [i64; 2]) -> HashMap<String, SdkValue> {
    HashMap::from([("grid".to_string(), grid(elements))])
}

struct Session {
    v: Value,
    signer: LocalSigner,
    provider: Node,
    contract: RunarContract,
}

impl Session {
    fn new() -> Self {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/sdk-call/array-outputs-then-call.json");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut provider = Node(MockProvider::testnet());
        provider.0.add_contract_utxo("contract", utxo_of(&v["contractUtxo"]));
        let contract = RunarContract::from_utxo(Self::artifact(&v), &utxo_of(&v["contractUtxo"])).unwrap();
        let signer = LocalSigner::new(v["privKeyHex"].as_str().unwrap()).unwrap();
        Session { v, signer, provider, contract }
    }

    fn artifact(v: &Value) -> RunarArtifact {
        serde_json::from_value(v["artifact"].clone()).unwrap()
    }

    /// Make call number `i` and check the tracked state against the chain.
    fn bump(&mut self, i: usize, options: Option<&CallOptions>, want_grid: [i64; 2], via_prepare: bool) {
        let want = self.v[["first", "withOutputs", "after"][i]].clone();
        self.provider.0.add_utxo(&self.signer.get_address().unwrap(), utxo_of(&self.v["fundingUtxos"][i]));
        if via_prepare {
            let prepared = self.contract.prepare_call("bump", &[], &mut self.provider, &self.signer, options).unwrap();
            assert_eq!(prepared.tx_hex, want["preparedTxHex"].as_str().unwrap(), "call {i}");
            assert_eq!(prepared.sighash, want["sighash"].as_str().unwrap(), "call {i}");
            self.contract.finalize_call(&prepared, &HashMap::new(), &mut self.provider).unwrap();
        } else {
            self.contract.call("bump", &[], &mut self.provider, &self.signer, options).unwrap();
        }
        assert_eq!(self.contract.state().get("grid"), Some(&grid(want_grid)), "call {i}");
        assert_eq!(self.contract.get_locking_script(), self.contract.get_utxo().unwrap().script, "call {i}");
        assert_eq!(self.provider.0.get_broadcasted_txs()[i], want["broadcastTxHex"].as_str().unwrap(), "call {i}");
    }

    /// The script of a contract that never held another grid, for the same spent outpoint.
    fn script_of(&self, elements: [i64; 2]) -> String {
        let mut other = RunarContract::new(Self::artifact(&self.v), vec![]);
        let mut new = state(elements);
        new.insert("_spentOutpointHash".to_string(), self.contract.state()["_spentOutpointHash"].clone());
        other.set_state(new);
        other.get_locking_script()
    }
}

#[test]
fn f0448_the_call_after_a_given_array_state_matches_the_vector() {
    let outputs = CallOptions {
        outputs: Some(vec![OutputSpec { satoshis: 10_000, state: state([3, 2]) }]),
        ..Default::default()
    };
    let new_state = CallOptions { new_state: Some(state([3, 2])), ..Default::default() };
    for options in [&outputs, &new_state] {
        for via_prepare in [false, true] {
            let mut s = Session::new();
            s.bump(0, None, [2, 2], via_prepare);
            s.bump(1, Some(options), [3, 2], via_prepare);
            s.bump(2, None, [4, 2], via_prepare);
        }
    }
}

#[test]
fn f0448_set_state_replaces_the_array() {
    let mut s = Session::new();
    s.bump(0, None, [2, 2], false);
    s.contract.set_state(state([7, 8]));
    assert_eq!(s.contract.get_locking_script(), s.script_of([7, 8]));
    s.contract.set_state(HashMap::from([("grid__1".to_string(), SdkValue::Int(9))]));
    assert_eq!(s.contract.state().get("grid"), Some(&grid([7, 9])));
    assert_eq!(s.contract.get_locking_script(), s.script_of([7, 9]));
    s.contract.set_state(state([2, 2]));
    s.bump(1, None, [3, 2], false);
}
