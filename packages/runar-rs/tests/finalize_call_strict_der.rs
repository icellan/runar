//! `finalize_call` takes an empty signature, or strict DER (BIP66) followed by
//! one sighash-type byte, and refuses everything else. The verdicts are the
//! cross-SDK vectors in `conformance/sdk-der/finalize-vectors.json`, which the
//! TypeScript suite compares with `@bsv/sdk` `Spend`.
//!
//! Proves: the verdict on every vector; a refused signature broadcasts nothing
//! and leaves the `PreparedCall` usable. Does not prove anything about the
//! curve arithmetic, a high S or the sighash type.

use std::collections::HashMap;

use bsv::transaction::Transaction as BsvTransaction;

use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::RunarArtifact;
use runar_lang::sdk::{
    DeployOptions, LocalSigner, MockProvider, Provider, RunarContract, SdkValue, Signer,
    TransactionData, Utxo,
};

const SIGNER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000009";

const SRC: &str = r#"
    class TwoSigs extends StatefulSmartContract {
      count: bigint;
      readonly owner: PubKey;
      constructor(count: bigint, owner: PubKey) {
        super(count, owner);
        this.count = count;
        this.owner = owner;
      }
      public inc(sig: Sig, other: Sig) {
        assert(checkSig(sig, this.owner) || checkSig(other, this.owner));
        this.count = this.count + 1n;
      }
    }
"#;

fn compile_two_sigs() -> RunarArtifact {
    let compiler_art =
        runar_compiler_rust::compile_from_source_str(SRC, Some("TwoSigs.runar.ts"))
            .expect("TwoSigs source should compile");
    let json = serde_json::to_string(&compiler_art).expect("serialize compiler artifact");
    serde_json::from_str(&json).expect("deserialize into SDK RunarArtifact")
}

/// Delegates every read to an underlying `MockProvider` but `broadcast()`
/// acks unconditionally — no script validation — mirroring a real network
/// provider. Not a `MockProvider::always_ack` usage: a plain hand-rolled
/// `Provider`.
struct AckAnythingProvider {
    inner: MockProvider,
    broadcasted_txs: Vec<String>,
}

impl Provider for AckAnythingProvider {
    fn get_transaction(&self, txid: &str) -> Result<TransactionData, String> {
        self.inner.get_transaction(txid)
    }
    fn broadcast(&mut self, tx: &BsvTransaction) -> Result<String, String> {
        let raw_tx = tx.to_hex().map_err(|e| format!("to_hex failed: {}", e))?;
        self.broadcasted_txs.push(raw_tx.clone());
        // Deterministic fake txid derived from the raw tx — this test never
        // inspects the txid value, only whether broadcast() was called.
        Ok(format!("{:064x}", self.broadcasted_txs.len()))
    }
    fn get_utxos(&self, address: &str) -> Result<Vec<Utxo>, String> {
        self.inner.get_utxos(address)
    }
    fn get_contract_utxo(&self, script_hash: &str) -> Result<Option<Utxo>, String> {
        self.inner.get_contract_utxo(script_hash)
    }
    fn get_network(&self) -> &str {
        self.inner.get_network()
    }
    fn get_fee_rate(&self) -> Result<i64, String> {
        self.inner.get_fee_rate()
    }
    fn get_raw_transaction(&self, txid: &str) -> Result<String, String> {
        self.inner.get_raw_transaction(txid)
    }
}

fn deploy() -> (RunarContract, AckAnythingProvider, LocalSigner) {
    let signer = LocalSigner::new(SIGNER_KEY).unwrap();
    let address = signer.get_address().unwrap();
    let pubkey = signer.get_public_key().unwrap();

    let mut mock = MockProvider::testnet();
    mock.add_utxo(
        &address,
        Utxo {
            txid: "dd".repeat(32),
            output_index: 0,
            satoshis: 500_000,
            script: build_p2pkh_script(&address),
        },
    );
    let mut provider = AckAnythingProvider { inner: mock, broadcasted_txs: Vec::new() };

    let mut contract = RunarContract::new(
        compile_two_sigs(),
        vec![SdkValue::Int(0), SdkValue::Bytes(pubkey)],
    );
    contract
        .deploy(
            &mut provider,
            &signer,
            &DeployOptions {
                satoshis: 50_000,
                change_address: None,
                funding_signer: None,
                acknowledge_unsound: vec![],
            },
        )
        .expect("deploy should succeed");

    (contract, provider, signer)
}

#[test]
fn finalize_call_takes_only_strict_der_or_an_empty_signature() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../../../conformance/sdk-der/finalize-vectors.json")).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(!vectors.is_empty());
    let good = vectors[0]["sig"].as_str().unwrap();
    let mut failures = Vec::new();
    for v in vectors {
        let (id, sig) = (v["id"].as_str().unwrap(), v["sig"].as_str().unwrap());
        let (mut contract, mut provider, signer) = deploy();
        let prepared = contract
            .prepare_call("inc", &[SdkValue::Auto, SdkValue::Auto], &mut provider, &signer, None)
            .expect("prepare_call should succeed");
        let before = provider.broadcasted_txs.len();
        let sigs = |b: &str| HashMap::from([(0, good.to_string()), (1, b.to_string())]);
        let got = contract.finalize_call(&prepared, &sigs(sig), &mut provider);
        if v["ok"].as_bool().unwrap() {
            if let Err(e) = got {
                failures.push(format!("{id}: refused: {e}"));
            }
            continue;
        }
        match got {
            Ok(_) => {
                failures.push(format!("{id}: accepted"));
                continue;
            }
            Err(e) if !(e.contains("signature for argument 1") && e.contains("strict DER")) => {
                failures.push(format!("{id}: unexpected error {e}"))
            }
            Err(_) => {}
        }
        assert_eq!(provider.broadcasted_txs.len(), before, "{id}: a refused signature was broadcast");
        contract.finalize_call(&prepared, &sigs(good), &mut provider).expect("usable after a refusal");
    }
    assert!(failures.is_empty(), "{} failed:\n{}", failures.len(), failures.join("\n"));
}
