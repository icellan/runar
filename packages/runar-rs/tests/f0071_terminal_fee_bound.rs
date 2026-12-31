//! F-0071: a terminal call with `terminal_outputs` has no change output, so
//! every satoshi the outputs do not take is miner fee. The SDK refuses a fee
//! above max(50_000, 10 x estimate) unless the caller sets `allow_high_fee`. All
//! seven SDKs use the same rule; the numbers below appear in the test of each tier.

use runar_lang::sdk::types::{RunarArtifact, TerminalOutput};
use runar_lang::sdk::{CallOptions, LocalSigner, MockProvider, RunarContract, Utxo};

const KEY: &str = "0000000000000000000000000000000000000000000000000000000000000003";

#[allow(clippy::too_many_arguments)]
fn check(name: &str, contract_sats: i64, script: &str, payout: i64, rate: i64, coin: Option<i64>, allow_high_fee: bool, refused: bool) {
    let artifact: RunarArtifact = serde_json::from_value(serde_json::json!({
        "version": "runar-v0.1.0", "contractName": "Escrow", "script": "51",
        "abi": { "constructor": { "params": [] }, "methods": [{ "name": "settle", "params": [], "isPublic": true }] },
    }))
    .unwrap();
    let signer = LocalSigner::new(KEY).unwrap();
    let mut provider = MockProvider::testnet();
    provider.set_fee_rate(rate);
    let cu = Utxo { txid: "d0".repeat(32), output_index: 0, satoshis: contract_sats, script: "51".into() };
    let mut contract = RunarContract::from_utxo(artifact, &cu).unwrap();
    let opts = CallOptions {
        terminal_outputs: Some(vec![TerminalOutput { script_hex: script.into(), satoshis: payout }]),
        fee_utxo: coin.map(|satoshis| Utxo { txid: "fe".repeat(32), output_index: 0, satoshis, script: small() }),
        allow_high_fee,
        ..Default::default()
    };
    let prepared = contract.prepare_call("settle", &[], &mut provider, &signer, Some(&opts));
    if refused {
        let err = prepared.err().unwrap_or_else(|| panic!("{name}: prepare_call must refuse"));
        assert!(err.contains("allow_high_fee"), "{name}: {err}");
        let err = contract.call("settle", &[], &mut provider, &signer, Some(&opts)).err().unwrap_or_else(|| panic!("{name}: call must refuse"));
        assert!(err.contains("allow_high_fee"), "{name}: {err}");
        assert!(provider.get_broadcasted_txs().is_empty(), "{name}");
    } else {
        assert!(prepared.unwrap_or_else(|e| panic!("{name}: {e}")).tx_hex.contains(script), "{name}");
    }
}

fn small() -> String {
    format!("76a914{}88ac", "bb".repeat(20))
}

#[test]
fn fee_floor() {
    let s = small();
    check("the floor", 51_000, &s, 1_000, 100, None, false, false);
    check("more than the floor", 51_001, &s, 1_000, 100, None, false, true);
    check("a fee coin at the floor", 50_000, &s, 50_000, 100, Some(50_000), false, false);
    check("a fee coin above the floor", 50_000, &s, 50_000, 100, Some(50_001), false, true);
}

#[test]
fn ten_times_the_estimate() {
    // One 60,000-byte output: 60,062 bytes in total, so 6,007 sats at 100 sat/KB.
    let big = format!("6a{}", "00".repeat(59_999));
    for (rate, max_fee) in [(100, 60_070), (500, 300_310), (0, 60_070), (1, 60_070)] {
        check(&format!("the bound at rate {rate}"), max_fee + 1, &big, 1, rate, None, false, false);
        check(&format!("above the bound at rate {rate}"), max_fee + 2, &big, 1, rate, None, false, true);
    }
}

#[test]
fn override_and_dust() {
    let s = small();
    check("any fee with allow_high_fee", 5_000_000, &s, 1_000, 100, None, true, false);
    check("a dust call", 1, &s, 1, 100, None, false, false);
    check("a dust call with a fee coin", 1, &s, 1, 100, Some(20), false, false);
}
