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

    private static final String ORDINARY = "0123456789abcdef".repeat(4);

    private static void deploy(String key, String network) {
        deploy(key, network, null, "mainnet");
    }

    private static void deploy(String key, String network, String changeAddress, String addressNetwork) {
        MockProvider provider = new MockProvider(network);
        deploy(new LocalSigner(key, addressNetwork), provider, provider, changeAddress);
    }

    private static void deploy(LocalSigner signer, MockProvider provider, Provider target, String changeAddress) {
        provider.addUtxo(signer.address(), new UTXO("ab".repeat(32), 0, 100_000,
            ScriptUtils.buildP2PKHScript(signer.address())));
        RunarArtifact artifact = new RunarArtifact(
            "runar-v1.0.0-rc.1", "1.0.0-rc.1", "Always", null,
            new RunarArtifact.ABI(new RunarArtifact.ABIConstructor(List.of()), List.of()),
            "51", "OP_1", "2026-12-31T00:00:00Z",
            List.of(), List.of(), List.of(), null, List.of(), null, List.of());
        new RunarContract(artifact, List.of()).deploy(target, signer, 1000, changeAddress);
    }

    private static final List<String> KEYS = List.of(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "a1b2c3d4e5f6".repeat(5) + "a1b2", "deadbeef".repeat(8), "cafebabe".repeat(8), "abcdef01".repeat(8),
            "11".repeat(32), "22".repeat(32), "33".repeat(32), "44".repeat(32), "55".repeat(32),
            "c3".repeat(32)); // Go's Charlie

    @Test
    void aTestKeyCannotFundAMainnetDeploy() {
        for (String key : KEYS) {
            var e = assertThrows(IllegalArgumentException.class, () -> deploy(key, "mainnet"), key);
            assertTrue(e.getMessage().contains("test key"), e.getMessage());
            deploy(key, "testnet");
        }
    }

    @Test
    void anOrdinaryKeyDeploysOnMainnet() {
        deploy(ORDINARY, "mainnet");
    }

    @Test
    void aTestKeyIsRefusedInItsTestnetAddressForm() {
        for (String key : KEYS) {
            var e = assertThrows(IllegalArgumentException.class, () -> deploy(key, "mainnet", null, "testnet"), key);
            assertTrue(e.getMessage().contains("the funding address") && e.getMessage().contains("test key"), e.getMessage());
        }
    }

    @Test
    void mainnetChangeCannotGoToATestKey() {
        for (String key : KEYS) {
            String pubKey = ScriptUtils.bytesToHex(new LocalSigner(key).pubKey());
            for (String form : List.of(
                new LocalSigner(key).address(), new LocalSigner(key, "testnet").address(),
                pubKey, ScriptUtils.buildP2PKHScript(pubKey).substring(6, 46).toUpperCase())) {
                var e = assertThrows(IllegalArgumentException.class,
                    () -> deploy(ORDINARY, "mainnet", form, "mainnet"), form);
                assertTrue(e.getMessage().contains("the change address") && e.getMessage().contains("test key"), e.getMessage());
                deploy(ORDINARY, "testnet", form, "mainnet");
            }
        }
    }

    /** A provider that does not override getNetwork() reports "", which may be mainnet. */
    @Test
    void anUnknownNetworkIsNotATestNetwork() {
        MockProvider inner = new MockProvider("testnet");
        Provider silent = new Provider() {
            @Override public List<UTXO> listUtxos(String address) { return inner.listUtxos(address); }
            @Override public String broadcastRaw(String txHex) { return inner.broadcastRaw(txHex); }
            @Override public UTXO getUtxo(String txid, int vout) { return inner.getUtxo(txid, vout); }
        };
        var e = assertThrows(IllegalArgumentException.class,
            () -> deploy(new LocalSigner(KEYS.get(0)), inner, silent, null));
        assertTrue(e.getMessage().contains("test key"), e.getMessage());
        deploy(new LocalSigner(ORDINARY), inner, silent, null);
    }
}
