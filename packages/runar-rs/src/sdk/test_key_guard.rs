//! Refuses the published test keys on mainnet (F-1693).

// The Rúnar SDKs ship these keys for tests, so anyone can spend coins sent to
// their addresses (F-1693). Every SDK holds the union of the seven key lists; the
// Go list has another CHARLIE.
const PUBLISHED_TEST_KEY_ADDRESSES: [&str; 11] = [
    "1F3sAm6ZtwLAUnj7d38pGFxtP3RVEvtsbV", // ALICE
    "1DZ7fCVer2DBK7XvMQxvFc1hbXLRyunQM4", // BOB
    "1ANL9AEytMoMwB8uTBRWcK6JhUNs7PDbxC", // CHARLIE
    "1Ljov72Bymu55PFahaptQnHxy9yKg5PSQG", // DAVE
    "1FaUUmdrRT33RRtFbZTRwffysKmq1vxz2W", // EVE
    "1Q1pE5vPGEEMqRcVRMbtBK842Y6Pzo6nK9", // FRANK
    "18aF6pYXKDSXjXHpidt2G6okdVdBr8zA7z", // GRACE
    "16Syw4SugWs4siKbK8cuxJXM2ukh2GKpRi", // HEIDI
    "1KcDEAcEYgV661HME6Sb6h4kQotaCanyHb", // IVAN
    "1Mbsb8YKL3d38qyEom29NRzLcQc1ajYQNH", // JUDY
    "1HzqHQR7KRxPSAgNAA5Xy3F4WFerFkcnrf", // CHARLIE (Go)
];

/// Refuses to fund a mainnet deploy from a published test key. Only a deploy: a
/// call is how coins get out of a contract.
pub(crate) fn assert_not_published_test_key(network: &str, address: &str, context: &str) -> Result<(), String> {
    if network == "mainnet" && PUBLISHED_TEST_KEY_ADDRESSES.contains(&address) {
        return Err(format!(
            "{context}: the funding address {address} belongs to a test key that the SDKs publish, \
             so anyone can spend its mainnet coins. Use a key of your own."
        ));
    }
    Ok(())
}
