package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * F-0593: {@code call()} refuses a wrong user-arg count and an oversized
 * contract script in {@code planCall}; the two prepare paths that do not go
 * through planCall (the stateless legacy path of {@code prepareCall} and
 * {@code prepareTerminalCall}) built a transaction from whatever arguments they
 * were given, so the failure surfaced only at broadcast, after the funding
 * inputs were signed. Proves both paths now refuse before anything is signed,
 * with call()'s message. Does not cover the stateful OP_PUSH_TX prepare path,
 * which already runs planCall.
 */
class F0593PrepareCallGuardsTest {

    private static final String PRIV =
        "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725";

    private static RunarArtifact p2pkh() throws Exception {
        var in = F0593PrepareCallGuardsTest.class.getClassLoader()
            .getResourceAsStream("artifacts/basic-p2pkh.runar.json");
        try (in) {
            return RunarArtifact.fromJson(new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8));
        }
    }

    private static RunarContract deployed(MockProvider provider, LocalSigner signer) throws Exception {
        String pkh = HexFormat.of().formatHex(Hash160.hash160(signer.pubKey()));
        RunarContract c = new RunarContract(p2pkh(), List.of(pkh));
        UTXO u = new UTXO("ab".repeat(32), 0, 10_000L, c.lockingScript());
        c.setCurrentUtxo(u);
        provider.addKnownOutpoint(u);
        return c;
    }

    @Test
    void statelessPrepareCallRefusesTooFewArgs() throws Exception {
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        RunarContract c = deployed(provider, signer);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> c.prepareCall("unlock", List.of(), provider, signer));
        assertTrue(e.getMessage().contains("expects 2 user args, got 0"), e.getMessage());
        assertEquals(0, provider.getBroadcastedTxs().size());
    }

    @Test
    void statelessPrepareCallRefusesTooManyArgs() throws Exception {
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        RunarContract c = deployed(provider, signer);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> c.prepareCall("unlock", Arrays.asList(null, null, "00"), provider, signer));
        assertTrue(e.getMessage().contains("expects 2 user args, got 3"), e.getMessage());
    }

    @Test
    void terminalPrepareRefusesWrongArgCount() throws Exception {
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        RunarContract c = deployed(provider, signer);
        CallOptions opts = CallOptions.terminal(List.of(
            new CallOptions.TerminalOutput(BigInteger.valueOf(9_000L), signer.address(), null)));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> c.prepareCallWithOptions("unlock", List.of(), opts, provider, signer));
        assertTrue(e.getMessage().contains("expects 2 user args, got 0"), e.getMessage());
    }

    @Test
    void terminalPrepareRefusesAnOversizedContractScript() throws Exception {
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        RunarContract c = deployed(provider, signer);
        c.setCurrentUtxo(new UTXO("cd".repeat(32), 0, 10_000L, "51".repeat(InputLimits.MAX_SCRIPT_BYTES + 1)));
        CallOptions opts = CallOptions.terminal(List.of(
            new CallOptions.TerminalOutput(BigInteger.valueOf(9_000L), signer.address(), null)));
        ScriptSizeExceededError e = assertThrows(ScriptSizeExceededError.class,
            () -> c.prepareCallWithOptions("unlock", Arrays.asList(null, null), opts, provider, signer));
        assertTrue(e.context().contains("prepareCall(unlock)"), e.context());
    }
}
