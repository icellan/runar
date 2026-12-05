package runar.lang.sdk;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F-0145 (AG-BUG-049 part 1): {@link TransactionBuilder#buildDeployTransaction}
 * rendered a stateful contract's locking script with a {@code null} initial
 * state, so the deployed output ended in a bare {@code 6a} (OP_RETURN) with
 * no serialized state after it. The first spend of that output reads its
 * state from the bytes after the separator, finds none, and cannot satisfy
 * the contract's state-continuation check: the funds are stuck.
 *
 * <p>Vectors are real TypeScript SDK output. Recipe (repo root, after
 * {@code pnpm build}): compile the contract below with
 * {@code compile(src, {fileName})} from {@code packages/runar-compiler/dist},
 * write the artifact with bigints serialized as {@code "<n>n"}, then
 * {@code new RunarContract(artifact, args).getLockingScript()} from
 * {@code packages/runar-sdk/dist}. The artifact goes to
 * {@code artifacts/f0145-*.runar.json}, the script to
 * {@code artifacts/f0145-*.ts-locking.hex}.
 *
 * <pre>
 * class F0145Bytes extends StatefulSmartContract {
 *   readonly owner: PubKey; count: bigint; data: ByteString; holder: PubKey;
 *   constructor(owner, count, data, holder) { super(owner, count, data, holder); ... }
 *   public update(sig: Sig, newData: ByteString) {
 *     assert(checkSig(sig, this.owner)); this.count = this.count + 1n; this.data = newData;
 *   }
 * }
 * args: ["02"+"11"*32, 7n, "deadbeefcafe", "03"+"22"*32]
 *
 * class F0145NoMut extends StatefulSmartContract {   // 0 mutable props
 *   readonly target: bigint;
 *   public check(x: bigint) { assert(x == this.target); }
 * }
 * args: [42n]
 * </pre>
 *
 * <p>Proves: the deploy output script (both the returned
 * {@code lockingScriptHex} and output 0 of the signed tx) is byte-identical
 * to the TS SDK's locking script for a stateful contract with
 * bigint / ByteString / PubKey state, and for a {@code StatefulSmartContract}
 * with no mutable state (no OP_RETURN section at all, like TS); a stateful
 * artifact whose state cannot be fully derived from the constructor args is
 * refused instead of being deployed with a truncated state section.
 *
 * <p>Does not prove: that the deployed output is spendable on-chain (no
 * broadcast or script execution here), the call path, or anything about
 * AG-BUG-049 parts 2-4 (TypedContractGenerator casts, StateSerializer null
 * encoding, 0-mutable-prop txPreimage double push), which are separate items.
 */
class F0145StatefulDeployBuilderTest {

    private static final String PRIV =
        "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725";

    private static String resource(String name) throws IOException {
        try (InputStream in = F0145StatefulDeployBuilderTest.class.getClassLoader()
                .getResourceAsStream("artifacts/" + name)) {
            if (in == null) throw new IOException("missing resource " + name);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
        }
    }

    private static TransactionBuilder.DeployResult deploy(RunarArtifact artifact, List<Object> args) {
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        provider.addUtxo(signer.address(), new UTXO("ab".repeat(32), 0, 1_000_000L,
            ScriptUtils.buildP2PKHScript(signer.address())));
        return TransactionBuilder.buildDeployTransaction(artifact, args, provider, signer, 10_000L, null);
    }

    private static void assertDeploysTsScript(TransactionBuilder.DeployResult r, String tsHex) {
        assertEquals(tsHex, r.lockingScriptHex(), "deploy locking script vs TS SDK getLockingScript()");
        RawTx parsed = RawTxParser.parse(r.txHex());
        assertEquals(tsHex, parsed.outputs.get(0).scriptPubKeyHex, "signed tx output 0 vs TS SDK");
    }

    @Test
    void statefulBytesDeployMatchesTsSdk() throws IOException {
        RunarArtifact artifact = RunarArtifact.fromJson(resource("f0145-stateful-bytes.runar.json"));
        String tsHex = resource("f0145-stateful-bytes.ts-locking.hex");
        List<Object> args = List.of(
            "02" + "11".repeat(32), BigInteger.valueOf(7), "deadbeefcafe", "03" + "22".repeat(32));

        TransactionBuilder.DeployResult r = deploy(artifact, args);

        // The state section must be present, not a bare trailing OP_RETURN.
        assertTrue(!r.lockingScriptHex().endsWith("6a"), "bare 6a: state section missing");
        assertDeploysTsScript(r, tsHex);
        // Same script RunarContract.deploy would fund.
        assertEquals(new RunarContract(artifact, args).lockingScript(), r.lockingScriptHex());
    }

    @Test
    void zeroMutablePropStatefulDeployMatchesTsSdk() throws IOException {
        RunarArtifact artifact = RunarArtifact.fromJson(resource("f0145-stateful-nomut.runar.json"));
        String tsHex = resource("f0145-stateful-nomut.ts-locking.hex");
        assertDeploysTsScript(deploy(artifact, List.of(BigInteger.valueOf(42))), tsHex);
    }

    @Test
    void statelessDeployUnchanged() throws IOException {
        RunarArtifact artifact = RunarArtifact.fromJson(resource("basic-p2pkh.runar.json"));
        List<Object> args = List.of("00".repeat(20));
        assertEquals(
            ContractScript.renderLockingScript(artifact, args, null),
            deploy(artifact, args).lockingScriptHex());
    }

    @Test
    void statefulDeployWithUnderivableStateIsRefused() throws IOException {
        // Drop the ctor param that feeds state field `holder` (index 3): no
        // initialValue, no matching constructor arg, so its state value is
        // unknown. Deploying anyway would lock funds behind a state section
        // that does not describe the contract.
        String json = resource("f0145-stateful-bytes.runar.json").replace(
            ",\n        {\n          \"name\": \"holder\",\n          \"type\": \"PubKey\"\n        }\n      ]",
            "\n      ]");
        RunarArtifact artifact = RunarArtifact.fromJson(json);
        assertEquals(3, artifact.abi().constructor().params().size(), "fixture edit applied");
        List<Object> args = List.of("02" + "11".repeat(32), BigInteger.valueOf(7), "deadbeefcafe");
        assertThrows(IllegalArgumentException.class, () -> deploy(artifact, args));
    }
}
