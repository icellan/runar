//! Escrow integration test — stateless contract with dual-signature checkSig.
//!
//! Escrow locks funds and allows release or refund via two methods, each
//! requiring signatures from two parties (dual-sig):
//!   - release(sellerSig, arbiterSig) — seller + arbiter must both sign
//!   - refund(buyerSig, arbiterSig) — buyer + arbiter must both sign
//!
//! This ensures no party can act alone. The arbiter serves as the trust anchor.
//!
//! **Gating**: all on-chain tests are gated with
//! `#[cfg_attr(not(feature = "regtest"), ignore)]`. They require a local Bitcoin
//! regtest node (see `integration/rust/README.md`). Run with:
//!     cargo test --features regtest
//! Tests without the gate (pure compile/script-size checks) run by default.

use crate::helpers::*;
use runar_lang::sdk::{DeployOptions, RunarContract, SdkValue};

#[test]
fn test_escrow_compile() {
    let artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts");
    assert_eq!(artifact.contract_name, "Escrow");
}

#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_escrow_deploy_three_pubkeys() {
    skip_if_no_node();

    let artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts");

    let mut provider = create_provider();
    let buyer = create_wallet();
    let seller = create_wallet();
    let arbiter = create_wallet();
    let (signer, _wallet) = create_funded_wallet(&mut provider);

    // Constructor: (buyer: PubKey, seller: PubKey, arbiter: PubKey)
    let mut contract = RunarContract::new(artifact, vec![
        SdkValue::Bytes(buyer.pub_key_hex),
        SdkValue::Bytes(seller.pub_key_hex),
        SdkValue::Bytes(arbiter.pub_key_hex),
    ]);

    let (deploy_txid, _tx) = contract
        .deploy(&mut provider, &*signer, &DeployOptions {
            satoshis: 5000,
            change_address: None,
            ..Default::default()
        })
        .expect("deploy failed");
    assert!(!deploy_txid.is_empty());
    assert_eq!(deploy_txid.len(), 64);
}

#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_escrow_deploy_same_key_multiple_roles() {
    skip_if_no_node();

    let artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts");

    let mut provider = create_provider();
    let buyer_and_arbiter = create_wallet();
    let seller = create_wallet();
    let (signer, _wallet) = create_funded_wallet(&mut provider);

    // Same key as both buyer and arbiter
    let mut contract = RunarContract::new(artifact, vec![
        SdkValue::Bytes(buyer_and_arbiter.pub_key_hex.clone()),
        SdkValue::Bytes(seller.pub_key_hex),
        SdkValue::Bytes(buyer_and_arbiter.pub_key_hex),
    ]);

    let (deploy_txid, _tx) = contract
        .deploy(&mut provider, &*signer, &DeployOptions {
            satoshis: 5000,
            change_address: None,
            ..Default::default()
        })
        .expect("deploy failed");
    assert!(!deploy_txid.is_empty());
}

/// release(sellerSig, arbiterSig) — method index 0
/// Uses the same key for both seller and arbiter roles so the SDK
/// auto-computes both signatures from the single signer.
#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_escrow_release() {
    skip_if_no_node();

    let artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts");

    let mut provider = create_provider();
    let buyer = create_wallet();
    // Use the funded signer as both seller and arbiter
    let (signer, signer_wallet) = create_funded_wallet(&mut provider);

    let mut contract = RunarContract::new(artifact, vec![
        SdkValue::Bytes(buyer.pub_key_hex),
        SdkValue::Bytes(signer_wallet.pub_key_hex.clone()),
        SdkValue::Bytes(signer_wallet.pub_key_hex.clone()),
    ]);

    contract
        .deploy(&mut provider, &*signer, &DeployOptions {
            satoshis: 5000,
            change_address: None,
            ..Default::default()
        })
        .expect("deploy failed");

    // release(sellerSig=Auto, arbiterSig=Auto) — both auto-computed from signer
    let (call_txid, _tx) = contract
        .call(
            "release",
            &[SdkValue::Auto, SdkValue::Auto],
            &mut provider,
            &*signer,
            None,
        )
        .expect("release failed");
    assert!(!call_txid.is_empty());
    assert_eq!(call_txid.len(), 64);
}

/// refund(buyerSig, arbiterSig) — method index 1
/// Uses the same key for both buyer and arbiter roles.
#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_escrow_refund() {
    skip_if_no_node();

    let artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts");

    let mut provider = create_provider();
    let seller = create_wallet();
    // Use the funded signer as both buyer and arbiter
    let (signer, signer_wallet) = create_funded_wallet(&mut provider);

    let mut contract = RunarContract::new(artifact, vec![
        SdkValue::Bytes(signer_wallet.pub_key_hex.clone()),
        SdkValue::Bytes(seller.pub_key_hex),
        SdkValue::Bytes(signer_wallet.pub_key_hex.clone()),
    ]);

    contract
        .deploy(&mut provider, &*signer, &DeployOptions {
            satoshis: 5000,
            change_address: None,
            ..Default::default()
        })
        .expect("deploy failed");

    // refund(buyerSig=Auto, arbiterSig=Auto)
    let (call_txid, _tx) = contract
        .call(
            "refund",
            &[SdkValue::Auto, SdkValue::Auto],
            &mut provider,
            &*signer,
            None,
        )
        .expect("refund failed");
    assert!(!call_txid.is_empty());
    assert_eq!(call_txid.len(), 64);
}

/// release needs BOTH the seller and the arbiter signature. One signer produces
/// both; making it neither party left both checkSig guards failing, so the
/// second was never shown to matter. Each half gets exactly one key wrong.
#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_escrow_release_wrong_signer_rejected() {
    skip_if_no_node();

    let artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts");

    let mut provider = create_provider();
    let other = create_wallet();
    let stranger = create_wallet();
    let (signer, wallet) = create_funded_wallet(&mut provider);
    let (mine, theirs) = (wallet.pub_key_hex.as_str(), stranger.pub_key_hex.as_str());

    // seller signature wrong, then arbiter signature wrong
    for bad in [(theirs, mine), (mine, theirs)] {
        // The keys are constructor arguments, so each spend deploys its own contract.
        let deploy = |provider: &mut LoggingRPCProvider, (first_key, arbiter_key): (&str, &str)| {
            let mut contract = RunarContract::new(artifact.clone(), vec![
                SdkValue::Bytes(other.pub_key_hex.clone()),
                SdkValue::Bytes(first_key.to_string()),
                SdkValue::Bytes(arbiter_key.to_string()),
            ]);
            contract
                .deploy(provider, &*signer, &DeployOptions {
                    satoshis: 5000,
                    change_address: None,
                    ..Default::default()
                })
                .expect("deploy failed");
            contract
        };
        assert_only_change_rejected_deployed(&mut provider, bad, (mine, mine), deploy, |provider, mut contract| {
            contract.call("release", &[SdkValue::Auto, SdkValue::Auto], provider, &*signer, None)
        });
    }
}

/// refund needs BOTH the buyer and the arbiter signature. One signer produces
/// both; making it neither party left both checkSig guards failing, so the
/// second was never shown to matter. Each half gets exactly one key wrong.
#[test]
#[cfg_attr(not(feature = "regtest"), ignore)]
fn test_escrow_refund_wrong_signer_rejected() {
    skip_if_no_node();

    let artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts");

    let mut provider = create_provider();
    let other = create_wallet();
    let stranger = create_wallet();
    let (signer, wallet) = create_funded_wallet(&mut provider);
    let (mine, theirs) = (wallet.pub_key_hex.as_str(), stranger.pub_key_hex.as_str());

    // buyer signature wrong, then arbiter signature wrong
    for bad in [(theirs, mine), (mine, theirs)] {
        // The keys are constructor arguments, so each spend deploys its own contract.
        let deploy = |provider: &mut LoggingRPCProvider, (first_key, arbiter_key): (&str, &str)| {
            let mut contract = RunarContract::new(artifact.clone(), vec![
                SdkValue::Bytes(first_key.to_string()),
                SdkValue::Bytes(other.pub_key_hex.clone()),
                SdkValue::Bytes(arbiter_key.to_string()),
            ]);
            contract
                .deploy(provider, &*signer, &DeployOptions {
                    satoshis: 5000,
                    change_address: None,
                    ..Default::default()
                })
                .expect("deploy failed");
            contract
        };
        assert_only_change_rejected_deployed(&mut provider, bad, (mine, mine), deploy, |provider, mut contract| {
            contract.call("refund", &[SdkValue::Auto, SdkValue::Auto], provider, &*signer, None)
        });
    }
}
