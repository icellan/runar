package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import runar.compiler.Cli;

/**
 * F-0677: re-finalizing a {@link PreparedCall} that was already committed
 * (and superseded by a later call) rewound {@code currentUtxo} to the output
 * that call had spent, while the tracked state kept the later values.
 * {@code finalizeCall} computed {@code ownsState} and said a repeat "must not
 * touch" the tracked state, but the guard only gated {@code restoreState};
 * {@code finishPushTx} (and the legacy tail of {@code finalizeCallOnce})
 * assigned {@code currentUtxo} unconditionally after the broadcast. The next
 * call then spent an already-spent outpoint and was refused as a double spend.
 *
 * <p>Proves: prepare A, finalize A, call C, finalize A again leaves
 * {@code currentUtxo} at C's continuation, the state at C's value, and the
 * next call still goes through; a normal prepare/finalize still advances the
 * UTXO. Does not prove: the legacy (non-OP_PUSH_TX) tail, which has the same
 * guard but no executable stateful fixture here; script acceptance (Java
 * ships no ScriptVM); behaviour against a provider that rejects the repeat
 * broadcast (the repeat then throws before any assignment).
 */
class F0677RefinalizeKeepsUtxoTest {

    private static final String SRC = String.join("\n",
        "import { StatefulSmartContract, assert } from 'runar-lang';",
        "",
        "class Gate extends StatefulSmartContract {",
        "  n: bigint;",
        "  constructor(n: bigint) { super(n); this.n = n; }",
        "  public bump(k: bigint) {",
        "    assert(k === 7n);",
        "    this.n = this.n + 1n;",
        "  }",
        "}", "");

    private static final class FlakyProvider implements Provider {
        @Override public String getNetwork() { return "testnet"; }

        final MockProvider inner = new MockProvider();
        boolean refuse;
        boolean failFeeRate;

        @Override public List<UTXO> listUtxos(String address) { return inner.listUtxos(address); }
        @Override public UTXO getUtxo(String txid, int vout) { return inner.getUtxo(txid, vout); }
        @Override public long getFeeRate() {
            if (failFeeRate) {
                failFeeRate = false;
                throw new IllegalStateException("HTTP 503");
            }
            return inner.getFeeRate();
        }
        @Override public String broadcastRaw(String txHex) {
            if (refuse) throw new IllegalStateException("node refused the transaction");
            return inner.broadcastRaw(txHex);
        }
    }

    private static final LocalSigner SIGNER = new LocalSigner("11".repeat(32));

    private static RunarArtifact compile() throws Exception {
        Path dir = Files.createTempDirectory("f0677-java");
        Path src = dir.resolve("Gate.runar.ts");
        Path out = dir.resolve("artifact.json");
        try {
            Files.writeString(src, SRC);
            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            int exit = new Cli(
                new PrintStream(stdout, true, StandardCharsets.UTF_8),
                new PrintStream(stderr, true, StandardCharsets.UTF_8)
            ).run(new String[] {"--source", src.toString(), "--emit-artifact", out.toString()});
            assertEquals(0, exit, stderr.toString(StandardCharsets.UTF_8));
            return RunarArtifact.fromJson(Files.readString(out));
        } finally {
            Files.deleteIfExists(out);
            Files.deleteIfExists(src);
            Files.deleteIfExists(dir);
        }
    }

    private static RunarContract deployGate(FlakyProvider provider) throws Exception {
        provider.inner.addUtxo(SIGNER.address(),
            new UTXO("aa".repeat(32), 0, 5_000_000L, ScriptUtils.buildP2PKHScript(SIGNER.address())));
        RunarContract contract = new RunarContract(compile(), List.of(BigInteger.ZERO));
        contract.deploy(provider, SIGNER, 50_000L, SIGNER.address());
        return contract;
    }

    private static final List<Object> SEVEN = List.of(BigInteger.valueOf(7));

    @Test
    void refinalizingAnOldPreparedCallDoesNotRewindTheTrackedUtxo() throws Exception {
        FlakyProvider provider = new FlakyProvider();
        RunarContract contract = deployGate(provider);

        PreparedCall a = contract.prepareCall("bump", SEVEN, provider, SIGNER);
        RunarContract.CallOutcome afterA = contract.finalizeCall(a, List.of(), provider);
        assertEquals(afterA.nextContractUtxo(), contract.currentUtxo());
        assertEquals(BigInteger.ONE, contract.state("n"));

        RunarContract.CallOutcome afterC = contract.call("bump", SEVEN, null, provider, SIGNER);
        UTXO cContinuation = contract.currentUtxo();
        assertEquals(afterC.nextContractUtxo(), cContinuation);
        assertEquals(BigInteger.TWO, contract.state("n"));

        // The repeat: A's tx is already accepted, the mock re-broadcast is idempotent.
        contract.finalizeCall(a, List.of(), provider);

        assertEquals(cContinuation, contract.currentUtxo(),
            "re-finalizing A moved currentUtxo back to an already-spent output");
        assertEquals(BigInteger.TWO, contract.state("n"));
        // And the contract is still usable: the next call spends C's continuation.
        contract.call("bump", SEVEN, null, provider, SIGNER);
        assertEquals(BigInteger.valueOf(3), contract.state("n"));
    }
}
