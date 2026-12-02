package runar.lang.sdk;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0080 (CL-BUG-501 / AG-BUG-045, Java part): the multi-signer
 * {@code prepareCallWithOptions} + {@code finalizeCall} terminal path for a
 * STATEFUL contract (or any {@code txPreimage} method) must broadcast the same
 * OP_PUSH_TX unlock {@code callWithOptions} broadcasts:
 * {@code [_codePart] args preimage [selector]}.
 *
 * <p>Before the fix {@code prepareTerminalCall} built that unlock correctly
 * into {@link PreparedCall#txHex()} but returned the PreparedCall with
 * {@code pushTx == null}, so {@code finalizeCall} rebuilt input 0 with the
 * plain {@code buildUnlockingScript} (user args + selector only) and
 * overwrote it: the broadcast unlock lost the preimage and {@code _codePart},
 * so every stateful terminal prepare/finalize spend was unspendable (fails
 * closed: the node rejects it, no funds move wrongly).
 *
 * <p>The Java tier has no Script VM (root CLAUDE.md, "Off-chain Script VM"),
 * so script validity cannot be executed here. What this test proves instead:
 * <ul>
 *   <li>the broadcast tx is byte-identical to the one {@code callWithOptions}
 *       builds for the same inputs (deterministic RFC 6979 signer);</li>
 *   <li>the broadcast input-0 unlock is byte-identical to the unlock the
 *       PreparedCall published (after the Sig splice) — i.e. finalize no
 *       longer rewrites it into a different shape;</li>
 *   <li>it carries the preimage push, and begins with the codePart push when
 *       the method is {@code usesCodePart} (issue #100);</li>
 *   <li>for TaffyTailVault.burn, the broadcast tx equals the bytes the
 *       TypeScript SDK's prepareCall + finalizeCall produce for the same
 *       artifact / args / options (a TS-generated vector, verified on the TS
 *       ScriptVM when it was generated — see {@link #TS_BURN_TX_HEX}).</li>
 * </ul>
 * It does NOT prove on-chain acceptance of the state-read case (that artifact
 * is a stale 0.5.0-go fixture), nor anything about the Rust / Python tiers.
 */
class F0080PreparedStatefulTerminalTest {

    private static final String METHOD_PRIV =
        "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725";
    private static final String FUNDING_PRIV =
        "0000000000000000000000000000000000000000000000000000000000000abc";

    /**
     * TypeScript SDK (packages/runar-sdk, built dist) prepareCall + finalizeCall
     * output for TaffyTailVault.burn with exactly the inputs of
     * {@link #taffyBurnPrepareFinalizeMatchesPrimaryAndTs}: same artifact
     * resource, ctor args, contract outpoint (ab..ab:0, 10000 sats), feeUtxo
     * (fe..fe:3, 5000 sats, funding key), one 10000-sat P2PKH output to the
     * owner, Sig = RFC 6979 ECDSA over prepared.sighash with the owner key.
     * The TS MockProvider accepted the broadcast with its default-on
     * validation, which runs @bsv/sdk's Spend over both inputs (contract
     * input included), so these bytes are script-valid. Generated for F-0080.
     */
    private static final String TS_BURN_TX_HEX =
        "0100000002abababababababababababababababababababababababababababababababab00000000fd2b0648304502"
        + "2100893802c96ce31f9f416a21c219516fe259997b57bf2a1f36d9b75b0fe34ef0350220027034268ab8eeb3c378d67a"
        + "1139f8caf03b6d19e881120604aaa16e6a8a6b43414dde050100000011536ab71fb20c121b689086f5e62bfcafed9c7c"
        + "6fde256a66a52d0789965818752adad0a7b9ceca853768aebb6965eca126a62965f698a0c1bc43d83db632adabababab"
        + "abababababababababababababababababababababababababababab00000000fd3f0576009c63757676aa517f517f51"
        + "7f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f51"
        + "7f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c"
        + "7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffff"
        + "ffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f"
        + "82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f"
        + "82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c"
        + "7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079"
        + "be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff8"
        + "3d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad69768254947f7701007e8101419d01687f"
        + "7782012c947f758258947f6d210250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352ac67"
        + "519d7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f51"
        + "7f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c"
        + "7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3b"
        + "a048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f8292"
        + "7f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f8292"
        + "7f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c"
        + "7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c"
        + "7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01"
        + "307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f778201"
        + "34947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f77686868"
        + "57798276043c050000819c6952947b7c7f517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f77"
        + "82012c947f758258947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f7767"
        + "75527f776868685679827751947f77517f7c01007e8176014c9f637f6776014c9c6375516776014d9c63755267014e9d"
        + "5468687f7c01007e817f680088547a02abcd8878820134947f77587f7581557a5679016a7e7c8276014c9f635280517f"
        + "757c7e67760200019f635280517f75014c7c7e7c7e6776030000019f635480527f75014d7c7e7c7e675580547f75014e"
        + "7c7e7c7e6868687e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f6355"
        + "80547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e547a547a00787c9c9163041976a9147b7e0288ac"
        + "7e7c58807c7e67007b7577687eaa7b820128947f7701207f75877777686a036a01411027000000000000ffffffff0491"
        + "25fa43a9cad5d348ccd452b48e3aeb0ab142f07b55028cd812ab4398f046000000004100000000fffffffffefefefefe"
        + "fefefefefefefefefefefefefefefefefefefefefefefefefefefe030000006a47304402204e381f834d35d6a91a91a7"
        + "49c648336177b48cfa5e8264b55f1ba2e52ccdb6860220748d48d234f23b11e13aebb9b1666b994598a4bec9d226bcf5"
        + "cec929a83424854121023ef30130654689a64c864d6dd38760481c55fc525e2c6c7084e2d2d3d4d51be9ffffffff0110"
        + "270000000000001976a914f54a5851e9372b87810a8e60cdd2e7cfd80b6e3188ac00000000";

    private static RunarArtifact loadArtifact(String leaf) throws Exception {
        var in = F0080PreparedStatefulTerminalTest.class.getClassLoader()
            .getResourceAsStream("artifacts/" + leaf);
        assertNotNull(in, "test artifact not found on classpath: " + leaf);
        try (in) {
            return RunarArtifact.fromJson(new String(in.readAllBytes(),
                java.nio.charset.StandardCharsets.UTF_8));
        }
    }

    private static RunarContract taffyVault(MockProvider provider, LocalSigner owner) throws Exception {
        RunarArtifact artifact = loadArtifact("taffytail-vault.runar.json");
        RunarContract c = new RunarContract(artifact, List.of(
            "6a0141", "abcd", HexFormat.of().formatHex(owner.pubKey())));
        UTXO spend = new UTXO("ab".repeat(32), 0, 10_000L, c.lockingScript());
        c.setCurrentUtxo(spend);
        provider.addKnownOutpoint(spend);
        return c;
    }

    private static RunarContract stateRead(MockProvider provider) throws Exception {
        RunarArtifact artifact = loadArtifact("state-read.runar.json");
        RunarContract c = new RunarContract(artifact, List.of("11".repeat(8) + "dd".repeat(20)));
        UTXO spend = new UTXO("cd".repeat(32), 0, 10_000L, c.lockingScript());
        c.setCurrentUtxo(spend);
        provider.addKnownOutpoint(spend);
        return c;
    }

    private static CallOptions terminalOpts(LocalSigner payee, LocalSigner funding) {
        List<CallOptions.TerminalOutput> outs = List.of(
            new CallOptions.TerminalOutput(BigInteger.valueOf(10_000L), payee.address(), null));
        UTXO feeUtxo = new UTXO("fe".repeat(32), 3, 5_000L,
            ScriptUtils.buildP2PKHScript(funding.address()));
        return CallOptions.terminal(outs).withFeeUtxo(feeUtxo).withFundingSigner(funding);
    }

    private static String input0(String txHex) {
        return RawTxParser.parse(txHex).inputs.get(0).scriptSigHex;
    }

    @Test
    void taffyBurnPrepareFinalizeMatchesPrimaryAndTs() throws Exception {
        LocalSigner owner = new LocalSigner(METHOD_PRIV);
        LocalSigner funding = new LocalSigner(FUNDING_PRIV);
        CallOptions opts = terminalOpts(owner, funding);

        MockProvider p1 = new MockProvider();
        RunarContract primary = taffyVault(p1, owner);
        RunarContract.CallOutcome primaryOut = primary.callWithOptions(
            "burn", Arrays.asList((Object) null), opts, p1, owner);

        MockProvider p2 = new MockProvider();
        RunarContract prep = taffyVault(p2, owner);
        PreparedCall prepared = prep.prepareCallWithOptions(
            "burn", Arrays.asList((Object) null), opts, p2, owner);
        assertEquals(List.of(0), prepared.sigIndices(), "burn(sig): one Sig slot");
        byte[] der = owner.sign(prepared.sighashes().get(0), null);
        RunarContract.CallOutcome out = prep.finalizeCall(prepared, List.of(der), p2);

        String preparedUnlock = input0(prepared.txHex());
        String broadcastUnlock = input0(out.rawTxHex());
        // Same length: the finalize splice replaces a 72-byte placeholder Sig
        // push with the real DER+flag push and nothing else.
        String sigPush = ScriptUtils.encodePushData(
            HexFormat.of().formatHex(der) + String.format("%02x", 0x41));
        String expectedBroadcast = preparedUnlock.replaceFirst(
            ScriptUtils.encodePushData("00".repeat(72)), java.util.regex.Matcher.quoteReplacement(sigPush));
        assertEquals(expectedBroadcast, broadcastUnlock,
            "finalizeCall must broadcast the prepared OP_PUSH_TX unlock with only the Sig spliced in");

        // The preimage is the last push before the selector; a 181+-byte
        // push needs PUSHDATA1/2, and the args-only unlock has none.
        assertTrue(broadcastUnlock.length() > 2 * 180,
            "the broadcast unlock must still carry the BIP-143 preimage push; got "
                + broadcastUnlock.length() / 2 + " bytes");

        assertEquals(primaryOut.rawTxHex(), out.rawTxHex(),
            "prepare/finalize terminal tx must match callWithOptions byte-for-byte");
        assertNull(prep.currentUtxo(), "terminal finalize clears the tracked UTXO");

        assertEquals(TS_BURN_TX_HEX, out.rawTxHex(),
            "Java prepare/finalize must match the TypeScript SDK's (Spend-validated) bytes");
    }

    @Test
    void stateReadTermCheckPrepareFinalizeKeepsCodePartAndPreimage() throws Exception {
        LocalSigner signer = new LocalSigner(METHOD_PRIV);
        LocalSigner funding = new LocalSigner(FUNDING_PRIV);
        CallOptions opts = terminalOpts(signer, funding);

        MockProvider p1 = new MockProvider();
        RunarContract primary = stateRead(p1);
        RunarArtifact.ABIMethod termCheck = loadArtifact("state-read.runar.json").abi().methods().stream()
            .filter(m -> m.name().equals("termCheck")).findFirst().orElseThrow();
        assertEquals(Boolean.TRUE, termCheck.usesCodePart(), "precondition: termCheck usesCodePart");
        RunarContract.CallOutcome primaryOut = primary.callWithOptions(
            "termCheck", List.of("dd".repeat(20)), opts, p1, signer);

        MockProvider p2 = new MockProvider();
        RunarContract prep = stateRead(p2);
        PreparedCall prepared = prep.prepareCallWithOptions(
            "termCheck", List.of("dd".repeat(20)), opts, p2, signer);
        assertTrue(prepared.sigIndices().isEmpty(), "termCheck has no Sig slot");
        RunarContract.CallOutcome out = prep.finalizeCall(prepared, List.of(), p2);

        String broadcastUnlock = input0(out.rawTxHex());
        assertEquals(input0(prepared.txHex()), broadcastUnlock,
            "no Sig to splice: the broadcast unlock must equal the prepared one");
        String codePart = ContractScript.extractCodePart(prep.lockingScript());
        assertTrue(broadcastUnlock.startsWith(ScriptUtils.encodePushData(codePart)),
            "usesCodePart terminal unlock must begin with the codePart push (issue #100)");
        assertEquals(primaryOut.rawTxHex(), out.rawTxHex(),
            "prepare/finalize terminal tx must match callWithOptions byte-for-byte");
    }
}
