//! F-0074: LocalSigner derived every address with the mainnet 0x00 P2PKH
//! version byte and had no network option, so a testnet/regtest caller got a
//! `1...` address and listed funding UTXOs at the wrong address.
//!
//! Proves: `LocalSigner::with_network` yields the 0x6f address for
//! "testnet"/"regtest", the 0x00 address for "mainnet", `LocalSigner::new` is
//! unchanged (mainnet), an unknown network is refused, and both addresses
//! build the same P2PKH script (same hash160).
//! Does not prove: testnet (0xEF) WIF decoding (still refused by the [5KL]
//! gate, tracked separately), or that the network matches the provider's.

use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::{LocalSigner, Signer};

const KEY_ONE: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const MAINNET: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
const TESTNET: &str = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r";
const P2PKH: &str = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac";

#[test]
fn f0074_default_is_mainnet() {
    assert_eq!(
        LocalSigner::new(KEY_ONE).unwrap().get_address().unwrap(),
        MAINNET
    );
    assert_eq!(
        LocalSigner::with_network(KEY_ONE, "mainnet")
            .unwrap()
            .get_address()
            .unwrap(),
        MAINNET
    );
}

#[test]
fn f0074_testnet_and_regtest_use_0x6f() {
    for net in ["testnet", "regtest"] {
        assert_eq!(
            LocalSigner::with_network(KEY_ONE, net)
                .unwrap()
                .get_address()
                .unwrap(),
            TESTNET,
            "{net}"
        );
    }
}

#[test]
fn f0074_unknown_network_refused() {
    assert!(LocalSigner::with_network(KEY_ONE, "stn").is_err());
}

#[test]
fn f0074_both_addresses_build_same_p2pkh() {
    assert_eq!(build_p2pkh_script(MAINNET), P2PKH);
    assert_eq!(build_p2pkh_script(TESTNET), P2PKH);
}
