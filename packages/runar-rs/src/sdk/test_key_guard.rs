//! Refuses the published test keys on mainnet (F-1693).

// The Rúnar SDKs ship these keys for tests, so anyone can spend coins paid to
// their public key hashes (F-1693). Every SDK holds the union of the seven key lists; the
// Go list has another CHARLIE.
const PUBLISHED_TEST_KEY_HASHES: [&str; 11] = [
    "9a1c78a507689f6f54b847ad1cef1e614ee23f1e", // ALICE
    "89b460e4e984ef496ff0b135712f3d9b9fc80482", // BOB
    "66c1d8577d77be82e3e0e6ac0e14402e3fc67ff3", // CHARLIE
    "d88306005f88e2f485f0b36cbbbc19a4690a6937", // DAVE
    "9fe66d04519c5bb39a5e458d817206e7e0eb80ec", // EVE
    "fc7250a211deddc70ee5a2738de5f07817351cef", // FRANK
    "531260aa2a199e228c537dfa42c82bea2c7c1f4d", // GRACE
    "3bc28d6d92d9073fb5e3adf481795eaf446bceed", // HEIDI
    "cc1b07838e387deacd0e5232e1e8b49f4c29e484", // IVAN
    "e1fae3324e28a4ef5ee01f14dd337ac6c85d1d90", // JUDY
    "ba7206de89300d9a565304c45154f567d96b3184", // CHARLIE (Go)
];

/// Refuses a deploy that pays from, or sends its change to, a published test key,
/// unless the provider reports a test network. Any other name may be mainnet. The
/// key hash is compared, because the same key also has a testnet address. Only a
/// deploy: a call is how coins get out of a contract.
pub(crate) fn assert_no_published_test_key(
    network: &str,
    funding: &str,
    change: &str,
    context: &str,
) -> Result<(), String> {
    if network == "testnet" || network == "regtest" {
        return Ok(());
    }
    for (role, address) in [("funding", funding), ("change", change)] {
        // Not an address: the deploy itself reports that for the change.
        let Ok(script) = super::script_utils::try_build_p2pkh_script(address) else { continue };
        if PUBLISHED_TEST_KEY_HASHES.contains(&script[6..46].to_lowercase().as_str()) {
            return Err(format!(
                "{context}: the {role} address {address} belongs to a test key that the SDKs publish, \
                 so anyone can spend its coins. Use a key of your own (provider network: {network:?})."
            ));
        }
    }
    Ok(())
}
