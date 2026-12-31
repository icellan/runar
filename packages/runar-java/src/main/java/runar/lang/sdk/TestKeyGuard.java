package runar.lang.sdk;

import java.util.Set;

/** Refuses the published test keys on mainnet (F-1693). */
final class TestKeyGuard {

    private TestKeyGuard() {}

    // The Rúnar SDKs ship these keys for tests, so anyone can spend coins sent to
    // their addresses (F-1693). Every SDK holds the union of the seven key lists; the
    // Go list has another CHARLIE.
    private static final Set<String> PUBLISHED_TEST_KEY_ADDRESSES = Set.of(
        "1F3sAm6ZtwLAUnj7d38pGFxtP3RVEvtsbV",
        "1DZ7fCVer2DBK7XvMQxvFc1hbXLRyunQM4",
        "1ANL9AEytMoMwB8uTBRWcK6JhUNs7PDbxC",
        "1Ljov72Bymu55PFahaptQnHxy9yKg5PSQG",
        "1FaUUmdrRT33RRtFbZTRwffysKmq1vxz2W",
        "1Q1pE5vPGEEMqRcVRMbtBK842Y6Pzo6nK9",
        "18aF6pYXKDSXjXHpidt2G6okdVdBr8zA7z",
        "16Syw4SugWs4siKbK8cuxJXM2ukh2GKpRi",
        "1KcDEAcEYgV661HME6Sb6h4kQotaCanyHb",
        "1Mbsb8YKL3d38qyEom29NRzLcQc1ajYQNH",
        "1HzqHQR7KRxPSAgNAA5Xy3F4WFerFkcnrf");

    /**
     * Refuses to fund a mainnet deploy from a published test key. Only a deploy:
     * a call is how coins get out of a contract.
     */
    static void assertNotPublished(String network, String address, String context) {
        if ("mainnet".equals(network) && PUBLISHED_TEST_KEY_ADDRESSES.contains(address)) {
            throw new IllegalArgumentException(context + ": the funding address " + address
                + " belongs to a test key that the SDKs publish, so anyone can spend its mainnet coins. "
                + "Use a key of your own.");
        }
    }
}
