package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * F-0072: with fundingSigner set, the funding coins are looked up at the funding
 * signer's address, and the caller must say where the change goes. The SDK used
 * to look at the method signer's address and pay the change there. The Java
 * MockProvider does not run the contract script; the tx hash is the one that the
 * script interpreters of the TS, Go, Rust and Python SDKs accept.
 */
class F0072FundingSignerChangeTest {

    /** sha256 of the call built from stateful-merge-prepared.json; the same in all seven SDKs. */
    private static final String CALL_TX_SHA256 =
        "db87197026cc62f302436b450d691ff520e0419d8ffb680c9c1e772f6cf9e3bf";
    private static final String NO_CHANGE = "fundingSigner is set without changeAddress";
    private static final String TRIVIAL = "{\"version\":\"runar-v0.1.0\",\"contractName\":\"Trivial\",\"script\":\"51\","
        + "\"abi\":{\"constructor\":{\"params\":[]},"
        + "\"methods\":[{\"name\":\"spend\",\"params\":[],\"isPublic\":true}]}}";

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(Object o) {
        return (Map<String, Object>) o;
    }

    private static Map<String, Object> load(String name) throws Exception {
        Path p = Paths.get(System.getProperty("user.dir"), "..", "..", "conformance", "sdk-call", name);
        return obj(Json.parse(Files.readString(p)));
    }

    private static void write(StringBuilder sb, Object v) {
        if (v == null) {
            sb.append("null");
        } else if (v instanceof Map<?, ?> m) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                write(sb, e.getKey().toString());
                sb.append(':');
                write(sb, e.getValue());
            }
            sb.append('}');
        } else if (v instanceof List<?> l) {
            sb.append('[');
            for (int i = 0; i < l.size(); i++) {
                if (i > 0) sb.append(',');
                write(sb, l.get(i));
            }
            sb.append(']');
        } else if (v instanceof String s) {
            sb.append('"');
            for (char c : s.toCharArray()) {
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    default -> {
                        if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                        else sb.append(c);
                    }
                }
            }
            sb.append('"');
        } else {
            sb.append(v);
        }
    }

    private static UTXO utxo(Object o) {
        Map<String, Object> u = obj(o);
        return new UTXO((String) u.get("txid"), ((Number) u.get("outputIndex")).intValue(),
            ((Number) u.get("satoshis")).longValue(), (String) u.get("script"));
    }

    private final Map<String, Object> guard = load("n426-change-address-guard.json");
    private final Map<String, Object> base = load("stateful-merge-prepared.json");
    private final LocalSigner signer = new LocalSigner((String) base.get("privKeyHex"));
    private final LocalSigner funder = new LocalSigner((String) guard.get("otherPrivKeyHex"));
    private final String other = (String) guard.get("otherAddress");
    private final String otherScript = ScriptUtils.buildP2PKHScript(other);
    private final MockProvider provider = new MockProvider();

    /** The method signer and the funding signer each own one coin. */
    F0072FundingSignerChangeTest() throws Exception {
        provider.addUtxo(signer.address(), utxo(base.get("fundingUtxo")));
        provider.addUtxo(other, new UTXO("cd".repeat(32), 1, 90_000, otherScript));
    }

    private static void assertRefused(String want, Executable call) {
        String message = assertThrows(IllegalArgumentException.class, call).getMessage();
        assertTrue(message.contains(want), message);
    }

    private CallOptions options() {
        return new CallOptions(null, null, null).withFundingSigner(funder);
    }

    @Test
    void deploySpendsTheFunderCoinAndRefusesWithoutChangeAddress() {
        RunarContract contract = new RunarContract(RunarArtifact.fromJson(TRIVIAL), List.of());
        DeployOptions opts = new DeployOptions().withSatoshis(1_000L).withFundingSigner(funder);
        assertRefused(NO_CHANGE, () -> contract.deploy(provider, signer, opts));
        assertRefused(NO_CHANGE, () -> contract.deploy(provider, signer, opts.withChangeAddress("")));
        assertTrue(provider.getBroadcastedTxs().isEmpty());
        String tx = contract.deploy(provider, signer, opts.withChangeAddress(other)).rawTxHex();
        assertTrue(tx.contains("cd".repeat(32)) && tx.contains(otherScript), tx);
    }

    @Test
    void statelessCallDoesTheSameAndTerminalOutputsNeedsNoAddress() {
        UTXO coin = new UTXO("c3".repeat(32), 0, 1_000, "51");
        provider.addKnownOutpoint(coin);
        RunarContract contract = RunarContract.fromUtxo(RunarArtifact.fromJson(TRIVIAL), coin);
        assertRefused(NO_CHANGE, () -> contract.prepareCallWithOptions("spend", List.of(), options(), provider, signer));
        assertRefused(NO_CHANGE, () -> contract.callWithOptions("spend", List.of(), options(), provider, signer));
        CallOptions terminal = CallOptions.terminal(
            List.of(new CallOptions.TerminalOutput(BigInteger.valueOf(900), null, "51"))).withFundingSigner(funder);
        contract.prepareCallWithOptions("spend", List.of(), terminal, provider, signer);
        String tx = contract.callWithOptions(
            "spend", List.of(), options().withChangeAddress(other), provider, signer).rawTxHex();
        assertTrue(tx.contains("cd".repeat(32)) && tx.contains(otherScript), tx);
    }

    @Test
    void statefulCallPaysTheChangeToChangeAddressInTheCovenantToo() throws Exception {
        StringBuilder artifactJson = new StringBuilder();
        write(artifactJson, base.get("artifact"));
        UTXO coin = utxo(base.get("contractUtxo"));
        provider.addKnownOutpoint(coin);
        RunarContract contract = RunarContract.fromUtxo(RunarArtifact.fromJson(artifactJson.toString()), coin);
        String method = (String) base.get("method");
        List<Object> args = new ArrayList<>();
        args.add(null);
        assertRefused(NO_CHANGE, () -> contract.callWithOptions(method, args, options(), provider, signer));
        assertRefused(NO_CHANGE, () -> contract.callWithOptions(method, args,
            options().withChangePubKey((String) guard.get("otherPubKeyHex")), provider, signer));
        assertRefused("does not match the change key", () -> contract.callWithOptions(method, args,
            options().withChangeAddress(other).withChangePubKey((String) base.get("pubKeyHex")), provider, signer));
        assertTrue(provider.getBroadcastedTxs().isEmpty());
        String tx = contract.callWithOptions(
            method, args, options().withChangeAddress(other), provider, signer).rawTxHex();
        assertEquals(CALL_TX_SHA256, ScriptUtils.bytesToHex(
            MessageDigest.getInstance("SHA-256").digest(ScriptUtils.hexToBytes(tx))));
    }
}
