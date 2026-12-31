package runar.lang.sdk;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-1712: the REST providers put the caller's address into the request path as
 * it was, so a {@code /}, {@code ?} or {@code ..} in it changed the request.
 *
 * <p>Proves: such an address is refused before a request is sent, and an
 * ordinary one is sent unchanged.
 * Does not prove: that an accepted address is a valid one, or that token
 * listings are checked against the raw transaction (they are not, in any SDK).
 */
class F1712ProviderAddressTest {

    private final List<String> urls = new ArrayList<>();
    private final HttpTransport transport = (method, url, headers, body) -> {
        urls.add(url);
        return new HttpTransport.Response(200, "[]");
    };

    @Test
    void anAddressThatWouldChangeTheRequestIsRefused() {
        GorillaPoolProvider gp = new GorillaPoolProvider("mainnet", transport);
        WhatsOnChainProvider woc = new WhatsOnChainProvider("mainnet", transport);
        for (String bad : new String[] {"1Other/unspent?x=", "../tx", "1Addr#", "1 Addr", "%2e", "", null}) {
            List<Executable> calls = List.of(
                () -> gp.listUtxos(bad), () -> woc.listUtxos(bad),
                () -> gp.getBSV20Balance(bad, "T"), () -> gp.getBSV21Balance(bad, "id"),
                () -> gp.getBSV20Utxos(bad, "T"), () -> gp.getBSV21Utxos(bad, "id"));
            for (Executable call : calls) {
                assertThrows(IllegalArgumentException.class, call, "address " + bad);
            }
        }
        assertEquals(List.of(), urls);
    }

    @Test
    void anOrdinaryAddressIsSentUnchanged() {
        String addr = "1KuiJbkuEwY6X5BguQh8EZx7aNyUdcY25V";
        new GorillaPoolProvider("mainnet", transport).listUtxos(addr);
        new WhatsOnChainProvider("mainnet", transport).listUtxos(addr);
        assertEquals(List.of(
            "https://ordinals.gorillapool.io/api/txos/address/" + addr + "/unspent",
            "https://api.whatsonchain.com/v1/bsv/main/address/" + addr + "/unspent"), urls);
    }
}
