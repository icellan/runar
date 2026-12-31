//! F-1693: the private keys of ALICE and the other test keys are public, and
//! nothing stopped a mainnet deploy that pays from, or sends its change to, one.

use runar_lang::sdk::{DeployOptions, LocalSigner, MockProvider, RunarArtifact, RunarContract, Signer, Utxo};
use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::test_keys::{ALICE, BOB, CHARLIE};

fn deploy(key: &str, network: &str, change: Option<&str>, address_network: &str) -> Result<(), String> {
    let artifact: RunarArtifact = serde_json::from_str(
        r#"{"version":"runar-v1.0.0-rc.1","contractName":"Always","script":"51",
            "abi":{"constructor":{"params":[]},"methods":[]}}"#,
    )
    .unwrap();
    let signer = LocalSigner::with_network(key, address_network)?;
    let address = signer.get_address()?;
    let mut provider = MockProvider::new(network);
    provider.add_utxo(
        &address,
        Utxo { txid: "ab".repeat(32), output_index: 0, satoshis: 100_000, script: build_p2pkh_script(&address) },
    );
    let options = DeployOptions { satoshis: 1000, change_address: change.map(String::from), ..Default::default() };
    RunarContract::new(artifact, vec![]).deploy(&mut provider, &signer, &options).map(|_| ())
}

/// The test keys of all seven SDKs. c3...: Go's Charlie.
fn keys() -> Vec<String> {
    let mut keys = vec![ALICE.priv_key.to_string(), BOB.priv_key.to_string(), CHARLIE.priv_key.to_string()];
    keys.extend(["cafebabe", "abcdef01"].map(|s| s.repeat(8)));
    keys.extend(["11", "22", "33", "44", "55", "c3"].map(|s| s.repeat(32)));
    keys
}

fn ordinary() -> String {
    "0123456789abcdef".repeat(4)
}

#[track_caller]
fn refused(result: Result<(), String>, role: &str) {
    let err = result.expect_err(role);
    assert!(err.contains(&format!("Always.deploy: the {role} address")) && err.contains("test key"), "{err}");
}

#[test]
fn a_test_key_cannot_fund_a_mainnet_deploy() {
    for key in keys() {
        refused(deploy(&key, "mainnet", None, "mainnet"), "funding");
        refused(deploy(&key, "mainnet", None, "testnet"), "funding");
        deploy(&key, "testnet", None, "mainnet").unwrap();
    }
}

#[test]
fn mainnet_change_cannot_go_to_a_test_key() {
    for key in keys() {
        let pub_key = LocalSigner::new(&key).unwrap().get_public_key().unwrap();
        let forms = [
            LocalSigner::new(&key).unwrap().get_address().unwrap(),
            LocalSigner::with_network(&key, "testnet").unwrap().get_address().unwrap(),
            build_p2pkh_script(&pub_key)[6..46].to_uppercase(),
            pub_key,
        ];
        for form in forms {
            refused(deploy(&ordinary(), "mainnet", Some(&form), "mainnet"), "change");
            deploy(&ordinary(), "testnet", Some(&form), "mainnet").unwrap();
        }
    }
}

#[test]
fn an_unknown_network_is_not_a_test_network() {
    for network in ["", "main"] {
        refused(deploy(ALICE.priv_key, network, None, "mainnet"), "funding");
        deploy(&ordinary(), network, None, "mainnet").unwrap();
    }
}

#[test]
fn an_ordinary_key_deploys_on_mainnet() {
    deploy(&ordinary(), "mainnet", None, "mainnet").unwrap();
}
