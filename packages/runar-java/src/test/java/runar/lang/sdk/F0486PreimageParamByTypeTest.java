package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import runar.compiler.Cli;

/**
 * F-0486: a stateless method's {@code SigHashPreimage} param is an auto-compute
 * slot whatever its name, and no null argument reaches the unlocking script.
 *
 * <p>The SDK chose the OP_PUSH_TX path by the name {@code txPreimage}. A null
 * for any other name took the plain stateless path and pushed the 181 zero
 * bytes that stand in for the fee estimate. The other six SDKs choose by type.
 *
 * <p>A param name is not part of the script, so {@code txPreimage} and
 * {@code pre} compile to one locking script and must give one transaction. The
 * single-input shapes are pinned to the TypeScript SDK's bytes, which the real
 * interpreter accepted. The merge is only compared between the two names. Java
 * has no script interpreter, so nothing here executes a script.
 */
class F0486PreimageParamByTypeTest {

    private static final String PRIV =
        "0000000000000000000000000000000000000000000000000000000000000003";

    private static RunarArtifact compile(String preimageName) throws Exception {
        String src = String.join("\n",
            "import { SmartContract, PubKey, Sig, Sha256, SigHashPreimage, assert, checkPreimage, checkSig, sha256 } from 'runar-lang';",
            "class PreimageGate extends SmartContract {",
            "  readonly owner: PubKey;",
            "  constructor(owner: PubKey) { super(owner); this.owner = owner; }",
            "  public unlock(" + preimageName + ": SigHashPreimage, x: bigint): void {",
            "    assert(checkPreimage(" + preimageName + "));",
            "    assert(x === 5n);",
            "  }",
            "  public open(sig: Sig, h: Sha256): void {",
            "    assert(sha256(this.owner) === h);",
            "    assert(checkSig(sig, this.owner));",
            "  }",
            "}", "");
        Path dir = Files.createTempDirectory("f0486-java");
        Path in = dir.resolve("PreimageGate.runar.ts");
        Path out = dir.resolve("artifact.json");
        try {
            Files.writeString(in, src);
            ByteArrayOutputStream err = new ByteArrayOutputStream();
            int exit = new Cli(
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8)
            ).run(new String[] {"--source", in.toString(), "--emit-artifact", out.toString()});
            assertEquals(0, exit, err.toString(StandardCharsets.UTF_8));
            return RunarArtifact.fromJson(Files.readString(out));
        } finally {
            Files.deleteIfExists(out);
            Files.deleteIfExists(in);
            Files.deleteIfExists(dir);
        }
    }

    private static final class Fixture {
        final LocalSigner signer = new LocalSigner(PRIV);
        final MockProvider provider = new MockProvider();
        final RunarContract contract;
        final UTXO extra;

        Fixture(String preimageName) throws Exception {
            RunarArtifact artifact = compile(preimageName);
            String locking = new RunarContract(artifact, List.of(ScriptUtils.bytesToHex(signer.pubKey()))).lockingScript();
            UTXO primary = new UTXO("aa".repeat(32), 0, 5000L, locking);
            extra = new UTXO("cc".repeat(32), 1, 7000L, locking);
            provider.addUtxo(signer.address(), new UTXO("bb".repeat(32), 0, 100_000L,
                ScriptUtils.buildP2PKHScript(signer.address())));
            provider.addKnownOutpoint(primary);
            provider.addKnownOutpoint(extra);
            contract = RunarContract.fromUtxo(artifact, primary);
        }

        CallOptions terminal() {
            return CallOptions.terminal(List.of(new CallOptions.TerminalOutput(
                BigInteger.valueOf(4000), null, ScriptUtils.buildP2PKHScript(signer.address()))));
        }

        String finish(PreparedCall prepared) {
            return contract.finalizeCall(prepared, List.of(), provider).rawTxHex();
        }
    }

    private static List<Object> args() {
        return Arrays.asList(null, BigInteger.valueOf(5));
    }

    private static String run(String shape, String name) throws Exception {
        Fixture f = new Fixture(name);
        switch (shape) {
            case "call":
                return f.contract.call("unlock", args(), null, f.provider, f.signer).rawTxHex();
            case "terminal":
                return f.contract.callWithOptions("unlock", args(), f.terminal(), f.provider, f.signer).rawTxHex();
            case "merge":
                return f.contract.callWithOptions("unlock", args(),
                    new CallOptions(null, null, null).withAdditionalContractInputs(List.of(f.extra)),
                    f.provider, f.signer).rawTxHex();
            case "prepare":
                return f.finish(f.contract.prepareCall("unlock", args(), f.provider, f.signer));
            case "prepareTerminal":
                return f.finish(f.contract.prepareCallWithOptions("unlock", args(), f.terminal(), f.provider, f.signer));
            default:
                throw new IllegalArgumentException(shape);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"call", "terminal", "merge", "prepare", "prepareTerminal"})
    void theParamNameDoesNotChangeTheTransaction(String shape) throws Exception {
        String named = run(shape, "txPreimage");
        assertEquals(named, run(shape, "pre"));

        // The same call through the TypeScript SDK, whose MockProvider ran the
        // scripts with @bsv/sdk Spend before it accepted the transaction.
        String ts = switch (shape) {
            case "call", "prepare" -> "29606a56407857d76d18d2239e79dc55da1a84f75f26d24c0a8db14c8d4f4d54";
            case "terminal", "prepareTerminal" -> "88ba8a13b7253ee7039bc40641ce8288994ec6378f026cceb8dda9e25605269b";
            default -> null; // merge: not built in TypeScript here
        };
        if (ts != null) {
            assertEquals(ts, ScriptUtils.bytesToHex(java.security.MessageDigest.getInstance("SHA-256")
                .digest(ScriptUtils.hexToBytes(named))));
        }

        // <preimage> <5> <method selector 0>: the preimage is in its declared
        // slot, once, and it is the preimage of input 0, not a stand-in.
        RawTx tx = RawTxParser.parse(named);
        String unlock = tx.inputs.get(0).scriptSigHex;
        assertTrue(unlock.startsWith("4d"), unlock.substring(0, 20));
        int len = Integer.parseInt(unlock.substring(4, 6) + unlock.substring(2, 4), 16);
        assertEquals("5500", unlock.substring(6 + 2 * len));
        String preimage = unlock.substring(6, 6 + 2 * len);
        assertEquals("01000000", preimage.substring(0, 8));
        assertEquals("aa".repeat(32) + "00000000", preimage.substring(2 * 68, 2 * 104));
    }

    @Test
    void aNullHashArgIsRefusedByEveryEntryPoint() throws Exception {
        List<Object> args = Arrays.asList(null, null); // Sig is auto-signed, Sha256 is not
        Fixture f = new Fixture("pre");
        for (Runnable r : List.<Runnable>of(
            () -> f.contract.call("open", args, null, f.provider, f.signer),
            () -> f.contract.callWithOptions("open", args, f.terminal(), f.provider, f.signer),
            () -> f.contract.prepareCall("open", args, f.provider, f.signer),
            () -> f.contract.prepareCallWithOptions("open", args, f.terminal(), f.provider, f.signer))) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, r::run);
            assertTrue(e.getMessage().contains("arg 'h'"), e.getMessage());
        }
        assertEquals(0, f.provider.getBroadcastedTxs().size());
    }

    @Test
    void theMockProviderRefusesATransactionThatIsNotHex() throws Exception {
        String good = run("call", "txPreimage");
        MockProvider provider = new Fixture("pre").provider;
        int at = 100;
        String bad = good.substring(0, at) + "null" + good.substring(at + 4);
        assertThrows(RuntimeException.class, () -> provider.broadcastRaw(bad));
        assertEquals(0, provider.getBroadcastedTxs().size());
    }
}
