//! F-0451, Rust side: artifact names in generated source, and token discovery
//! without constructor slots. `LocalSigner` already refused keys outside
//! [1, n-1] and `encode_arg` already refused an unresolved value; the key
//! range is pinned here.

use std::panic::catch_unwind;

use runar_lang::sdk::codegen::generate_rust;
use runar_lang::sdk::provider::MockProvider;
use runar_lang::sdk::signer::{LocalSigner, MockSigner};
use runar_lang::sdk::types::{RunarArtifact, Utxo};
use runar_lang::sdk::{Signer, TokenWallet};

fn artifact(names: [&str; 5]) -> RunarArtifact {
    let [contract, ctor, method, param, state] = names;
    serde_json::from_value(serde_json::json!({
        "version": "runar-v0.1.0",
        "contractName": contract,
        "abi": {
            "constructor": { "params": [{ "name": ctor, "type": "bigint" }] },
            "methods": [{ "name": method, "params": [{ "name": param, "type": "bigint" }], "isPublic": true }]
        },
        "script": "51",
        "stateFields": [{ "name": state, "type": "bigint", "index": 0 }]
    }))
    .unwrap()
}

#[test]
fn generate_rust_refuses_a_name_that_is_not_an_identifier() {
    let good = ["Vault", "owner", "spend", "_x1", "count"];
    assert!(generate_rust(&artifact(good)).contains("Vault"));
    for bad in ["X {}\nfn evil() {}\nstruct Y", "a\"); evil(\"", "a b", "", "a\n", "1a", "$x"] {
        for i in 0..5 {
            let mut names = good;
            names[i] = bad;
            let artifact = artifact(names);
            let result = catch_unwind(std::panic::AssertUnwindSafe(|| generate_rust(&artifact)));
            assert!(result.is_err(), "name {:?} at position {} was accepted", bad, i);
        }
    }
}

#[test]
fn token_wallet_finds_an_instance_without_constructor_slots() {
    let cases = [
        // codeSepIndex 1 is baked as OP_1 over the OP_0 placeholder.
        ("codeSepIndexSlots", serde_json::json!([{ "byteOffset": 2, "codeSepIndex": 1 }]), "76a900ac", "76a951"),
        // The deployed code part is 8 bytes long.
        ("codePartLenSlots", serde_json::json!([{ "byteOffset": 3 }]), "76a90400000000ac", "76a90408000000"),
    ];
    for (field, slots, script, deployed) in cases {
        for (tail, want) in [("ac", 1), ("ad", 0)] {
            let mut json = serde_json::json!({
                "version": "runar-v0.1.0",
                "contractName": "Token",
                "abi": { "constructor": { "params": [] }, "methods": [] },
                "script": script,
                "stateFields": [{ "name": "balance", "type": "bigint", "index": 0 }]
            });
            json[field] = slots.clone();
            let artifact: RunarArtifact = serde_json::from_value(json).unwrap();
            let mut provider = MockProvider::testnet();
            let signer = MockSigner::new();
            provider.add_utxo(&signer.get_address().unwrap(), Utxo {
                txid: "aa".repeat(32),
                output_index: 0,
                satoshis: 1000,
                script: format!("{deployed}{tail}6a0100"),
            });
            let wallet = TokenWallet::new(artifact, Box::new(provider), Box::new(signer));
            assert_eq!(wallet.get_utxos().unwrap().len(), want, "{field} {tail}");
        }
    }
}

#[test]
fn local_signer_refuses_a_key_out_of_range() {
    let top = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd03641";
    for key in ["0".repeat(64), format!("{top}41"), format!("{top}42"), "f".repeat(64)] {
        assert!(LocalSigner::new(&key).is_err(), "{key}");
    }
    assert!(LocalSigner::new(&format!("{top}40")).is_ok());
}
