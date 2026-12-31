package runar.lang.sdk;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0074: LocalSigner derived every address with the mainnet 0x00 P2PKH
 * version byte and had no network option, so a testnet/regtest caller got a
 * {@code 1...} address and listed funding UTXOs at the wrong address.
 *
 * <p>Proves: {@code new LocalSigner(hex, network)} gives the 0x6f address for
 * "testnet"/"regtest", the 0x00 address for "mainnet", the one-argument
 * constructor is unchanged (mainnet), an unknown network is refused, and both
 * addresses build the same P2PKH script (same hash160).
 *
 * <p>Also proves that {@link LocalSigner#fromWIF(String)} keeps the network of
 * the WIF: a 0xEF (testnet) key gives the 0x6f address, a 0x80 key the 0x00 one.
 *
 * <p>Does not prove that the signer's network matches the provider's: nothing
 * compares the two. A 0xEF WIF does not say whether it is testnet or regtest;
 * both use the same address version.
 */
class F0074LocalSignerNetworkTest {

    private static final String KEY_ONE =
        "0000000000000000000000000000000000000000000000000000000000000001";
    private static final String MAINNET = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
    private static final String TESTNET = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r";
    private static final String P2PKH = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac";

    @Test
    void defaultIsMainnet() {
        assertEquals(MAINNET, new LocalSigner(KEY_ONE).address());
        assertEquals(MAINNET, new LocalSigner(KEY_ONE, "mainnet").address());
    }

    @Test
    void testnetAndRegtestUse0x6f() {
        assertEquals(TESTNET, new LocalSigner(KEY_ONE, "testnet").address());
        assertEquals(TESTNET, new LocalSigner(KEY_ONE, "regtest").address());
    }

    @Test
    void unknownNetworkRefused() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> new LocalSigner(KEY_ONE, "stn"));
        assertTrue(e.getMessage().contains("network"), e.getMessage());
    }

    @Test
    void bothAddressesBuildSameP2PKH() {
        assertEquals(P2PKH, ScriptUtils.buildP2PKHScript(MAINNET));
        assertEquals(P2PKH, ScriptUtils.buildP2PKHScript(TESTNET));
    }

    // KEY_ONE as WIF, computed outside this SDK: Base58Check(version || key [|| 01]).
    private static final String WIF_MAINNET = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    private static final String WIF_TESTNET = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
    private static final String WIF_TESTNET_UNCOMPRESSED = "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx";

    @Test
    void testnetWifKeepsItsNetwork() {
        assertEquals(TESTNET, LocalSigner.fromWIF(WIF_TESTNET).address());
        assertEquals(TESTNET, LocalSigner.fromWIF(WIF_TESTNET_UNCOMPRESSED).address());
    }

    @Test
    void mainnetWifStaysMainnet() {
        assertEquals(MAINNET, LocalSigner.fromWIF(WIF_MAINNET).address());
    }
}
