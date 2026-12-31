//! F-0456 (CL-BUG-358): a method with two or more `this.addOutput(...)` calls,
//! called without `CallOptions.outputs`, was built with ONE continuation at the
//! spent input's value. The covenant's hashOutputs commits to both outputs, so
//! the node rejects the spend with an opaque script error.
//!
//! Proves: `call` and `prepare_call` refuse such a call and name
//! `CallOptions.outputs`, with and without `new_state`; nothing is signed or
//! broadcast; the tracked state is unchanged. Control: with `outputs` the same
//! method still builds both continuations.
//! Does NOT prove: that a node accepts the control transaction (the Rust
//! ScriptVm cannot run a continuation covenant, see `g1_raw_outputs_spend.rs`),
//! or that the caller's `outputs` match what the method emits.

use std::cell::Cell;
use std::collections::HashMap;

use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::{OutputSpec, RunarArtifact};
use runar_lang::sdk::{
    CallOptions, DeployOptions, LocalSigner, MockProvider, RunarContract, SdkValue, Signer, Utxo,
};

const SRC: &str = r#"
class Splitter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public split() {
    this.addOutput(1000n, this.count + 1n);
    this.addOutput(1000n, this.count + 100n);
  }
}
"#;

/// Counts the signatures it is asked for.
struct CountingSigner {
    inner: LocalSigner,
    signed: Cell<usize>,
}

impl Signer for CountingSigner {
    fn get_public_key(&self) -> Result<String, String> {
        self.inner.get_public_key()
    }
    fn get_address(&self) -> Result<String, String> {
        self.inner.get_address()
    }
    fn sign(
        &self,
        tx_hex: &str,
        input_index: usize,
        subscript: &str,
        satoshis: i64,
        sig_hash_type: Option<u32>,
    ) -> Result<String, String> {
        self.signed.set(self.signed.get() + 1);
        self.inner.sign(tx_hex, input_index, subscript, satoshis, sig_hash_type)
    }
}

fn state(count: i64) -> HashMap<String, SdkValue> {
    HashMap::from([("count".to_string(), SdkValue::Int(count))])
}

fn deployed() -> (RunarContract, MockProvider, CountingSigner) {
    let compiled = runar_compiler_rust::compile_from_source_str(SRC, Some("Splitter.runar.ts"))
        .expect("Splitter compiles");
    let artifact: RunarArtifact =
        serde_json::from_str(&serde_json::to_string(&compiled).unwrap()).expect("artifact");
    let signer = CountingSigner {
        inner: LocalSigner::new("0000000000000000000000000000000000000000000000000000000000000003")
            .unwrap(),
        signed: Cell::new(0),
    };
    let address = signer.get_address().unwrap();
    let mut provider = MockProvider::testnet();
    for txid in ["aa", "bb"] {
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
    signer.signed.set(0);
    (contract, provider, signer)
}

fn assert_refused(options: Option<CallOptions>) {
    let (mut contract, mut provider, signer) = deployed();
    let err = contract
        .call("split", &[], &mut provider, &signer, options.as_ref())
        .expect_err("call must refuse two continuations without CallOptions.outputs");
    assert!(err.contains("2 state continuations") && err.contains("outputs"), "{err}");
    let err = contract
        .prepare_call("split", &[], &mut provider, &signer, options.as_ref())
        .err()
        .expect("prepare_call must refuse it too");
    assert!(err.contains("2 state continuations"), "{err}");
    assert_eq!(signer.signed.get(), 0, "refused before signing");
    assert_eq!(provider.get_broadcasted_txs().len(), 1, "only the deploy was broadcast");
    assert_eq!(contract.state().get("count"), Some(&SdkValue::Int(5)));
}

#[test]
fn f0456_two_add_outputs_without_outputs_are_refused() {
    assert_refused(None);
}

#[test]
fn f0456_new_state_does_not_bypass_the_refusal() {
    assert_refused(Some(CallOptions { new_state: Some(state(6)), ..Default::default() }));
}

#[test]
fn f0456_control_explicit_outputs_still_build_both_continuations() {
    let (mut contract, mut provider, signer) = deployed();
    let options = CallOptions {
        outputs: Some(vec![
            OutputSpec { satoshis: 1000, state: state(6) },
            OutputSpec { satoshis: 1000, state: state(105) },
        ]),
        ..Default::default()
    };
    let prepared = contract
        .prepare_call("split", &[], &mut provider, &signer, Some(&options))
        .expect("explicit outputs");
    // Each output is sats, varint, codePart, OP_RETURN, 8-byte count.
    assert!(prepared.tx_hex.contains("6a0600000000000000e803000000000000"), "count 6, then a 1000-sat output");
    assert!(prepared.tx_hex.contains("6a6900000000000000"), "count 105");
}
