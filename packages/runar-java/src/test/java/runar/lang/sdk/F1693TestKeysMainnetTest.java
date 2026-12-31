package runar.lang.sdk;

import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F-1693: the private keys of the SDK test keys (Alice and the others) are
 * public, and nothing stopped a mainnet deploy that one of them pays for.
 */
class F1693TestKeysMainnetTest {

    private static void deploy(String key, String network) {
        LocalSigner signer = new LocalSigner(key);
        MockProvider provider = new MockProvider(network);
        provider.addUtxo(signer.address(), new UTXO("ab".repeat(32), 0, 100_000,
            ScriptUtils.buildP2PKHScript(signer.address())));
        RunarArtifact artifact = new RunarArtifact(
            "runar-v1.0.0-rc.1", "1.0.0-rc.1", "Always", null,
            new RunarArtifact.ABI(new RunarArtifact.ABIConstructor(List.of()), List.of()),
            "51", "OP_1", "2026-12-31T00:00:00Z",
            List.of(), List.of(), List.of(), null, List.of(), null, List.of());
        new RunarContract(artifact, List.of()).deploy(provider, signer, 1000);
    }

    @Test
    void aTestKeyCannotFundAMainnetDeploy() {
        List<String> keys = List.of(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "a1b2c3d4e5f6".repeat(5) + "a1b2", "deadbeef".repeat(8), "cafebabe".repeat(8), "abcdef01".repeat(8),
            "11".repeat(32), "22".repeat(32), "33".repeat(32), "44".repeat(32), "55".repeat(32),
            "c3".repeat(32));
        for (String key : keys) {
            var e = assertThrows(IllegalArgumentException.class, () -> deploy(key, "mainnet"), key);
            assertTrue(e.getMessage().contains("test key"), e.getMessage());
            deploy(key, "testnet");
        }
    }

    @Test
    void anOrdinaryKeyDeploysOnMainnet() {
        deploy("0123456789abcdef".repeat(4), "mainnet");
    }
}
