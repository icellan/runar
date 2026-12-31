//! F-1693: the private keys of ALICE and the other test keys are public, and
//! nothing stopped a mainnet deploy that one of them pays for.

use runar_lang::sdk::{DeployOptions, LocalSigner, MockProvider, RunarArtifact, RunarContract, Signer, Utxo};
use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::test_keys::{ALICE, BOB, CHARLIE};

fn deploy(key: &str, network: &str) -> Result<(), String> {
    let artifact: RunarArtifact = serde_json::from_str(
        r#"{"version":"runar-v1.0.0-rc.1","contractName":"Always","script":"51",
            "abi":{"constructor":{"params":[]},"methods":[]}}"#,
    )
    .unwrap();
    let signer = LocalSigner::new(key)?;
    let address = signer.get_address()?;
    let mut provider = MockProvider::new(network);
    provider.add_utxo(
        &address,
        Utxo { txid: "ab".repeat(32), output_index: 0, satoshis: 100_000, script: build_p2pkh_script(&address) },
    );
    let options = DeployOptions { satoshis: 1000, ..Default::default() };
    RunarContract::new(artifact, vec![]).deploy(&mut provider, &signer, &options).map(|_| ())
}

#[test]
fn a_test_key_cannot_fund_a_mainnet_deploy() {
    // c3...: Go's Charlie.
    for key in [ALICE.priv_key, BOB.priv_key, CHARLIE.priv_key, &"11".repeat(32), &"c3".repeat(32)] {
        let err = deploy(key, "mainnet").expect_err(key);
        assert!(err.contains("Always.deploy: the funding address") && err.contains("test key"), "{err}");
        deploy(key, "testnet").unwrap();
    }
}

#[test]
fn an_ordinary_key_deploys_on_mainnet() {
    deploy(&"0123456789abcdef".repeat(4), "mainnet").unwrap();
}
