//! Fee rate 0 is a valid rate and a negative rate is refused, as in the
//! TypeScript SDK (user decision 2026-12-28).
//!
//! Test proves: `Some(0)` gives fee 0 in the estimators, both builders and
//! `deploy`; `None` still means 100; a negative provider rate is an `Err` from
//! `deploy` and a terminal call, with nothing broadcast. The builders' `Err` for
//! a negative rate is in f0613_unvalidated_input.rs.
//! Test does not prove: that a miner accepts a transaction without a fee.

use runar_lang::sdk::deployment::{build_deploy_transaction, estimate_deploy_fee, select_utxos};
use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::{RunarArtifact, TerminalOutput};
use runar_lang::sdk::{
    build_call_transaction, estimate_call_fee, CallOptions, DeployOptions, LocalSigner, MockProvider, RunarContract,
    Signer, Utxo,
};

const KEY: &str = "0000000000000000000000000000000000000000000000000000000000000003";

fn change_script() -> String {
    format!("76a914{}88ac", "ff".repeat(20))
}

fn utxo(script: String) -> Utxo {
    Utxo { txid: "ab".repeat(32), output_index: 0, satoshis: 100_000, script }
}

fn artifact() -> RunarArtifact {
    serde_json::from_value(serde_json::json!({
        "version": "runar-v0.1.0", "contractName": "Escrow", "script": "51",
        "abi": { "constructor": { "params": [] }, "methods": [{ "name": "settle", "params": [], "isPublic": true }] },
    }))
    .unwrap()
}

#[test]
fn rate_zero_is_used() {
    assert_eq!(estimate_deploy_fee(1, 25, Some(0), 0, 0), 0);
    assert_eq!(estimate_call_fee(25, 1, 1, Some(0)), 0);
    assert_eq!(estimate_deploy_fee(1, 25, None, 0, 0), 23);
    let coins = [utxo(change_script()), utxo(change_script())];
    assert_eq!(select_utxos(&coins, 100_000, 25, Some(0), 0, 0).len(), 1);

    // 50_000 = 50c3000000000000 as the change value: no fee is taken.
    let (tx, _) = build_deploy_transaction("51", &coins[..1], 50_000, "", &change_script(), Some(0)).unwrap();
    assert_eq!(tx.matches("50c3000000000000").count(), 2, "{tx}");
    let (_, _, change) = build_call_transaction(
        &coins[0], "51", Some("51"), Some(60_000), None, Some(&change_script()), None, Some(0),
    )
    .unwrap();
    assert_eq!(change, 40_000);
}

#[test]
fn deploy_at_the_provider_rate() {
    for rate in [0, -1] {
        let signer = LocalSigner::new(KEY).unwrap();
        let address = signer.get_address().unwrap();
        let mut provider = MockProvider::testnet();
        provider.set_fee_rate(rate);
        provider.add_utxo(&address, utxo(build_p2pkh_script(&address)));
        let options = DeployOptions { satoshis: 100_000, ..Default::default() };
        let r = RunarContract::new(artifact(), vec![]).deploy(&mut provider, &signer, &options);
        if rate == 0 {
            r.expect("deploy of the whole coin at rate 0");
            assert_eq!(provider.get_broadcasted_txs().len(), 1);
        } else {
            let err = r.err().expect("a negative rate must be refused");
            assert!(err.contains("invalid fee rate"), "{err}");
            assert!(provider.get_broadcasted_txs().is_empty());
        }
    }
}

#[test]
fn terminal_call_refuses_a_negative_rate() {
    let signer = LocalSigner::new(KEY).unwrap();
    let mut provider = MockProvider::testnet();
    provider.set_fee_rate(-1);
    let cu = Utxo { satoshis: 60_000, ..utxo("51".into()) };
    let mut contract = RunarContract::from_utxo(artifact(), &cu).unwrap();
    let opts = CallOptions {
        terminal_outputs: Some(vec![TerminalOutput { script_hex: change_script(), satoshis: 1 }]),
        ..Default::default()
    };
    let err = contract.prepare_call("settle", &[], &mut provider, &signer, Some(&opts)).err().expect("must be refused");
    assert!(err.contains("invalid fee rate"), "{err}");
}
