package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;
import runar.compiler.Cli;

/**
 * F-0147 (AG-BUG-049 part 4): a {@code StatefulSmartContract} with ZERO mutable
 * properties pushed its BIP-143 preimage twice when called through the Java SDK.
 *
 * <p>Such a contract has empty {@code stateFields} ({@code isStateful()} false)
 * but still auto-injects {@code checkPreimage}, so its ABI carries a
 * {@code txPreimage: SigHashPreimage} param that stays visible to the caller
 * (the caller passes {@code null} for it, exactly as in the TS SDK). The
 * OP_PUSH_TX unlock builder pushed every user arg, that {@code txPreimage} slot
 * included, and then appended the real preimage again. At HEAD the slot was a
 * {@code null}, which the arg encoder wrote as the push {@code 02null}: the
 * unlock carried a garbage push plus an extra stack item, so the method could
 * not be spent through the Java SDK.
 *
 * <p>Reference bytes: {@link #N270_METHOD_B_TX_HEX} and
 * {@link #N433_TERMINAL_TX_HEX} are the TS SDK's broadcast bytes for the same
 * contract, keys and UTXOs, pinned in
 * {@code packages/runar-sdk/src/__tests__/n433-stateless-oppushtx-no-sign.test.ts}
 * (N-270 / N-433 vectors). TS's MockProvider validates every broadcast with the
 * real {@code @bsv/sdk} {@code Spend} interpreter, so those bytes are a spend a
 * node accepts. In them the contract input unlock is
 * {@code <sig> <preimage> <selector>}: the preimage sits once, in its ABI slot.
 *
 * <p>Proves: the Java SDK's single-input call, terminal call and merge
 * (extra contract input) of a zero-mutable-field StatefulSmartContract produce
 * byte-identical transactions to the TS SDK (hence one preimage push, in the
 * ABI slot); the external-signer flow ({@code prepareCall} /
 * {@code prepareCallWithOptions} + {@code finalizeCall}) with the TS-style
 * {@code [null, null]} args does too, for the non-terminal and the terminal
 * vector (before F-0147 it threw a NullPointerException in
 * {@code PreparedCall}, because nothing resolved the null preimage slot); and a
 * STATELESS {@code SmartContract} whose method takes
 * {@code txPreimage: SigHashPreimage} (same unlock builder) matches the TS SDK
 * bytes for {@code spend([null])} ({@link #STATELESS_SPEND_TX_HEX}).
 *
 * <p>Does NOT prove: on-chain execution by Java itself (Java ships no
 * ScriptVM; acceptance is inherited from the TS vectors). Stateful contracts
 * WITH mutable fields are not pinned here; their unlock path is gated off by
 * {@code isStateful()} and covered by their own cross-tier tests
 * (N038SighashSingleCallTest, N292, N253, AdditionalContractInputsTest).
 * N412StatelessIntentWitnessTest is NOT a control for the stateless
 * preimage shape (its contract has no SigHashPreimage param); the only Java pin
 * for that shape is {@link #statelessTxPreimageCallMatchesTsReference}, and
 * only for a method whose sole param is {@code txPreimage}. A stateless method
 * whose preimage param has another name still routes by name around this
 * builder (F-0486); a zero-mutable contract calling addOutput is not covered.
 */
class F0147ZeroMutableStatefulPreimagePushTest {

    private static final String PRIV =
        "0000000000000000000000000000000000000000000000000000000000000003";

    // Same source as TWO_METHOD_SRC in the TS n433 test.
    private static final String SRC = String.join("\n",
        "import { StatefulSmartContract, PubKey, Sig, assert, checkSig } from 'runar-lang';",
        "class TwoMethodReadonly extends StatefulSmartContract {",
        "  readonly owner: PubKey;",
        "  constructor(owner: PubKey) { super(owner); this.owner = owner; }",
        "  public methodA(sig: Sig): void { assert(checkSig(sig, this.owner)); }",
        "  public methodB(sig: Sig): void { assert(checkSig(sig, this.owner)); }",
        "}", "");

    /** TS SDK: contract.call('methodB', [null, null]) (N-270 vector). */
    private static final String N270_METHOD_B_TX_HEX =
        "0100000002aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000fdc202473044022025" +
        "bdb788c88800da0e122ee07bd7e7cf108c4c6d53ebf09ed2ed7f37e4ab1ec3022012880daf6cb232de74f645e6c69e69b74e" +
        "7096257735aea1ff394d87d6309fcf414d760201000000ef9b6802354444eada24842d68525e3b2860d0af5b1b6abc6c2438" +
        "eb193da948752adad0a7b9ceca853768aebb6965eca126a62965f698a0c1bc43d83db632adaaaaaaaaaaaaaaaaaaaaaaaaaa" +
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000fdd70176aa517f517f517f517f517f517f517f517f517f517f517f" +
        "517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e" +
        "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e" +
        "7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f5279" +
        "52798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82" +
        "927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f" +
        "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e" +
        "7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
        "027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad6982" +
        "54947f7701007e8101419d2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac68881300" +
        "0000000000ffffffffb80a35939e20ceea1e5b24188c0630fdc61fad29e98ab26a0a7546b96748de06000000004100000051" +
        "ffffffffbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb000000006a47304402200274b164" +
        "4d07fe4be16d71199ab51edb6c62666285ae09526a0badb16bbc815c022019c1ea6f05f733859e15312ef965dd2cb0fb9d6f" +
        "8c4632828763fc7a1fad2238412102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ffffff" +
        "ff01c9990100000000001976a9147dd65592d0ab2fe0d0257d571abf032cd9db93dc88ac00000000";

    /** TS SDK: terminal call('methodB', [null, null], {terminalOutputs: [P2PKH 4000]}). */
    private static final String N433_TERMINAL_TX_HEX =
        "0100000001aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000fdc302483045022100" +
        "923a5fee18fb37ef44a838f67ddf578473ec3ac72becc46c99e78caa1a11423f022038c8f6f613e9b1b6c61a200f443ee698" +
        "7755170a43ff9c2056e0dccc8ca84953414d7602010000006324e33631b1cb491f73dac8baa476a642eaeccfc7e00c270876" +
        "4468c82a4e6c3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044aaaaaaaaaaaaaaaaaaaaaaaa" +
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000fdd70176aa517f517f517f517f517f517f517f517f517f517f51" +
        "7f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c" +
        "7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c" +
        "7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f52" +
        "7952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f" +
        "82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f8292" +
        "7f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c" +
        "7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817" +
        "98027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad69" +
        "8254947f7701007e8101419d2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac688813" +
        "000000000000ffffffff5a1ddad12332f96e1d310e510254be705e6fea5b749df0e0192092b1d56a4c140000000041000000" +
        "51ffffffff01a00f0000000000001976a9147dd65592d0ab2fe0d0257d571abf032cd9db93dc88ac00000000";

    // Same contract as examples/ts/all-readonly-cleanstack (TS N-258 vector source).
    private static final String CLEANSTACK_SRC = String.join("\n",
        "import { StatefulSmartContract, PubKey, Sig, assert, checkSig } from 'runar-lang';",
        "class AllReadonlyCleanstack extends StatefulSmartContract {",
        "  readonly owner: PubKey;",
        "  constructor(owner: PubKey) { super(owner); this.owner = owner; }",
        "  public claim(sig: Sig): void {",
        "    const ownerCopy = this.owner;",
        "    assert(checkSig(sig, this.owner));",
        "  }",
        "}", "");

    /** TS SDK: AllReadonlyCleanstack claim([null, null]) merging an extra contract input (N-258 vector). */
    private static final String N258_MERGE_TX_HEX =
        "0100000003aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000fde502483045022100" +
        "ade686ada1bdadb2468b07f0699412c9d7016ca589633ac0730ea806c47437db022073f4f2a4e1bc2def562624d3ac86e423" +
        "3410ca8aa84e102615ea3176fd84bb85414d990201000000f81f4842d6ef7032c06b4ab50d5a9c032c4704fa3f20d7267e85" +
        "0a75e8da307f82a7d5bb59fc957ff7f737ca0b8be713c705d6173783ad5edb067819bed70be8aaaaaaaaaaaaaaaaaaaaaaaa" +
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000fdfa0176aa517f517f517f517f517f517f517f517f517f517f51" +
        "7f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c" +
        "7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c" +
        "7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f52" +
        "7952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f" +
        "82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f8292" +
        "7f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c" +
        "7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817" +
        "98027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad69" +
        "8254947f7701007e8101419d2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f97c2102f9" +
        "308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac778813000000000000ffffffffbeeb1fa51f" +
        "eba41db76fb4b7c36a128ec3bec67bada65fbf951be782f1d1c09e0000000041000000ffffffffcccccccccccccccccccccc" +
        "cccccccccccccccccccccccccccccccccccccccccc01000000fde5024830450221009a9a66120d3a5e7f7d936b6b3c5a5011" +
        "6922b0eb6ae6255cc2c4280bab7b2f8b02200cb7382c58409af60b09bde18c241316f68dd95f2d1326109142f7794953704a" +
        "414d990201000000f81f4842d6ef7032c06b4ab50d5a9c032c4704fa3f20d7267e850a75e8da307f82a7d5bb59fc957ff7f7" +
        "37ca0b8be713c705d6173783ad5edb067819bed70be8cccccccccccccccccccccccccccccccccccccccccccccccccccccccc" +
        "cccccccc01000000fdfa0176aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f51" +
        "7f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c" +
        "7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2" +
        "bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f8292" +
        "7f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82" +
        "927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c" +
        "7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e" +
        "23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e2103" +
        "8ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad698254947f7701007e8101419d2102f930" +
        "8a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f97c2102f9308a019258c31049344f85f89d5229b5" +
        "31c845836f99b08601f113bce036f9ac77581b000000000000ffffffffbeeb1fa51feba41db76fb4b7c36a128ec3bec67bad" +
        "a65fbf951be782f1d1c09e0000000041000000ffffffffbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" +
        "bbbbbbbbbb0000000069463043021f10b0ce2db56a17ad04c53de15da45671cd370f10aef72f52f1b07d41c9c4c102206ccf" +
        "57f5b8e81448179f0882f269ffca5baddf87066c7c2cbf48fa4a6c0b7e7c412102f9308a019258c31049344f85f89d5229b5" +
        "31c845836f99b08601f113bce036f9ffffffff01d0b40100000000001976a9147dd65592d0ab2fe0d0257d571abf032cd9db" +
        "93dc88ac00000000";

    // Stateless SmartContract with an explicit txPreimage param.
    private static final String STATELESS_SRC = String.join("\n",
        "import { SmartContract, PubKey, SigHashPreimage, assert, checkPreimage } from 'runar-lang';",
        "class PreimageGate extends SmartContract {",
        "  readonly owner: PubKey;",
        "  constructor(owner: PubKey) { super(owner); this.owner = owner; }",
        "  public spend(txPreimage: SigHashPreimage): void { assert(checkPreimage(txPreimage)); }",
        "}", "");

    /**
     * TS SDK (run from source via vitest, MockProvider with Spend validation on):
     * PreimageGate, primary aa..:0 5000 sats, funding bb..:0 100000 sats, key 3,
     * contract.call('spend', [null], provider, signer).
     */
    private static final String STATELESS_SPEND_TX_HEX =
        "0100000002aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000fd48024d4502010000" +
        "00ef9b6802354444eada24842d68525e3b2860d0af5b1b6abc6c2438eb193da948752adad0a7b9ceca853768aebb6965eca1" +
        "26a62965f698a0c1bc43d83db632adaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000000" +
        "00fda60176aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f" +
        "517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e" +
        "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dc" +
        "aebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f" +
        "82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f8292" +
        "7f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e" +
        "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667e" +
        "f9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121" +
        "491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad8813000000000000ffffffffea012cfa78216362da211c7e" +
        "aeb6b000ec3d8e86a2ca2eb062c37bde648061630000000041000000ffffffffbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" +
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbb000000006b483045022100da05864b7f58afd8755185affb072ede67770de17f1a53dbf4" +
        "fc73f80a2a44cc0220189d16e019d99ad232db21cd46969a85fcf9287d9685d69015280d0b130b6b39412102f9308a019258" +
        "c31049344f85f89d5229b531c845836f99b08601f113bce036f9ffffffff01d6990100000000001976a9147dd65592d0ab2f" +
        "e0d0257d571abf032cd9db93dc88ac00000000";

    private static RunarArtifact compile() throws Exception {
        return compile(SRC, "TwoMethodReadonly.runar.ts");
    }

    private static RunarArtifact compile(String source, String fileName) throws Exception {
        Path dir = Files.createTempDirectory("f0147-java");
        Path src = dir.resolve(fileName);
        Path out = dir.resolve("artifact.json");
        try {
            Files.writeString(src, source);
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

    private record Fixture(RunarContract contract, MockProvider provider, LocalSigner signer) {}

    private static Fixture fixture() throws Exception {
        return fixture(compile());
    }

    private static Fixture fixture(RunarArtifact artifact) throws Exception {
        // Premise: no mutable field (a StatefulSmartContract, or a stateless control).
        assertFalse(artifact.isStateful());

        LocalSigner signer = new LocalSigner(PRIV);
        String pubKey = ScriptUtils.bytesToHex(signer.pubKey());
        String lockingHex = new RunarContract(artifact, List.of(pubKey)).lockingScript();
        UTXO primary = new UTXO("aa".repeat(32), 0, 5000L, lockingHex);
        UTXO funding = new UTXO("bb".repeat(32), 0, 100_000L, ScriptUtils.buildP2PKHScript(signer.address()));
        MockProvider provider = new MockProvider();
        provider.addUtxo(signer.address(), funding);
        provider.addKnownOutpoint(primary);
        return new Fixture(RunarContract.fromUtxo(artifact, primary), provider, signer);
    }

    @Test
    void singleInputCallMatchesTsReference() throws Exception {
        Fixture f = fixture();
        assertEquals("StatefulSmartContract", f.contract().artifact().parentClass());
        f.contract().call("methodB", Arrays.asList(null, null), null, f.provider(), f.signer());
        List<String> txs = f.provider().getBroadcastedTxs();
        assertEquals(N270_METHOD_B_TX_HEX, txs.get(txs.size() - 1));
    }

    @Test
    void terminalCallMatchesTsReference() throws Exception {
        Fixture f = fixture();
        String p2pkh = ScriptUtils.buildP2PKHScript(f.signer().address());
        f.contract().callWithOptions("methodB", Arrays.asList(null, null),
            CallOptions.terminal(List.of(
                new CallOptions.TerminalOutput(BigInteger.valueOf(4000), null, p2pkh))),
            f.provider(), f.signer());
        List<String> txs = f.provider().getBroadcastedTxs();
        assertEquals(N433_TERMINAL_TX_HEX, txs.get(txs.size() - 1));
    }

    @Test
    void zeroMutableMergeMatchesTsReference() throws Exception {
        Fixture f = fixture(compile(CLEANSTACK_SRC, "AllReadonlyCleanstack.runar.ts"));
        UTXO extra = new UTXO("cc".repeat(32), 1, 7000L, f.contract().lockingScript());
        f.provider().addKnownOutpoint(extra);
        f.contract().callWithOptions("claim", Arrays.asList(null, null),
            new CallOptions(null, null, null).withAdditionalContractInputs(List.of(extra)),
            f.provider(), f.signer());
        List<String> txs = f.provider().getBroadcastedTxs();
        assertEquals(N258_MERGE_TX_HEX, txs.get(txs.size() - 1));
    }

    private static List<byte[]> signAll(PreparedCall prepared, LocalSigner signer) {
        List<byte[]> sigs = new java.util.ArrayList<>();
        for (byte[] sighash : prepared.sighashes()) sigs.add(signer.sign(sighash, null));
        return sigs;
    }

    @Test
    void prepareFinalizeCallMatchesTsReference() throws Exception {
        Fixture f = fixture();
        PreparedCall prepared = f.contract().prepareCall(
            "methodB", Arrays.asList(null, null), f.provider(), f.signer());
        RunarContract.CallOutcome out = f.contract().finalizeCall(
            prepared, signAll(prepared, f.signer()), f.provider());
        assertEquals(N270_METHOD_B_TX_HEX, out.rawTxHex());
    }

    @Test
    void prepareFinalizeTerminalCallMatchesTsReference() throws Exception {
        Fixture f = fixture();
        String p2pkh = ScriptUtils.buildP2PKHScript(f.signer().address());
        PreparedCall prepared = f.contract().prepareCallWithOptions("methodB", Arrays.asList(null, null),
            CallOptions.terminal(List.of(
                new CallOptions.TerminalOutput(BigInteger.valueOf(4000), null, p2pkh))),
            f.provider(), f.signer());
        RunarContract.CallOutcome out = f.contract().finalizeCall(
            prepared, signAll(prepared, f.signer()), f.provider());
        assertEquals(N433_TERMINAL_TX_HEX, out.rawTxHex());
    }

    @Test
    void statelessTxPreimageCallMatchesTsReference() throws Exception {
        RunarArtifact artifact = compile(STATELESS_SRC, "PreimageGate.runar.ts");
        assertEquals("SmartContract", artifact.parentClass());
        Fixture f = fixture(artifact);
        f.contract().call("spend", Arrays.asList((Object) null), null, f.provider(), f.signer());
        List<String> txs = f.provider().getBroadcastedTxs();
        assertEquals(STATELESS_SPEND_TX_HEX, txs.get(txs.size() - 1));
    }
}
