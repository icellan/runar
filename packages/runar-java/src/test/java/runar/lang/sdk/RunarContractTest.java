package runar.lang.sdk;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import runar.lang.sdk.RunarArtifact.StateField;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end {@link RunarContract} lifecycle: construct → deploy →
 * call → state mutation. Uses {@link MockProvider} for broadcast and
 * {@link LocalSigner} for signing. Mirrors the contract-lifecycle
 * coverage in {@code packages/runar-py/tests/test_contract_lifecycle.py}.
 */
class RunarContractTest {

    private static final String PRIV =
        "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725";

    @Test
    void constructorRejectsArgCountMismatch() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        IllegalArgumentException ex = assertThrows(
            IllegalArgumentException.class,
            () -> new RunarContract(artifact, List.of())
        );
        assertTrue(ex.getMessage().contains("expected 1 constructor args"));
    }

    @Test
    void constructorAcceptsCorrectArgCount() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        RunarContract contract = new RunarContract(artifact, List.of("00".repeat(20)));
        assertSame(artifact, contract.artifact());
        assertNotNull(contract.lockingScript());
    }

    @Test
    void statelessContractHasEmptyInitialState() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        RunarContract contract = new RunarContract(artifact, List.of("00".repeat(20)));
        assertTrue(contract.state().isEmpty(), "stateless contract: state map empty");
    }

    @Test
    void statefulContractInitialStateFromConstructorArgs() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/stateful-counter.runar.json");
        // stateful-counter: state field is `counter` (initialized from
        // first constructor arg).
        RunarContract contract = new RunarContract(artifact, List.of(BigInteger.valueOf(42)));
        // The contract artifact has at least one state field; whatever its
        // name, the value at that field should equal the constructor arg.
        Map<String, Object> state = contract.state();
        assertFalse(state.isEmpty(), "stateful contract: state map populated");
        // F-0899: asserted by NAME. containsValue(42) cannot tell which slot
        // the arg landed in (nor that a wrong slot did not also get it).
        assertEquals(java.util.Set.of("count", "_spentOutpointHash"), state.keySet());
        assertEquals(BigInteger.valueOf(42), state.get("count"),
            "constructor arg must populate the `count` state field; state=" + state);
    }

    @Test
    void lockingScriptChangesWhenStateMutated() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/stateful-counter.runar.json");
        RunarContract contract = new RunarContract(artifact, List.of(BigInteger.valueOf(0)));
        String initial = contract.lockingScript();

        // F-0899: the removed lines built a mutated map that was never used.
        // A contract constructed with count = 1 stands in for the mutated one;
        // the locking script must differ ONLY in the state section after the
        // OP_RETURN separator, and that section must be the serialised state.
        RunarContract mutated = new RunarContract(artifact, List.of(BigInteger.valueOf(1)));
        String after = mutated.lockingScript();
        String tail0 = "6a" + StateSerializer.serialize(artifact.stateFields(), Map.of("count", BigInteger.ZERO, "_spentOutpointHash", "00".repeat(32)));
        String tail1 = "6a" + StateSerializer.serialize(artifact.stateFields(), Map.of("count", BigInteger.ONE, "_spentOutpointHash", "00".repeat(32)));
        assertNotEquals(tail0, tail1);
        assertTrue(initial.endsWith(tail0), "initial script must end with the count=0 state section");
        assertTrue(after.endsWith(tail1), "mutated script must end with the count=1 state section");
        assertEquals(initial.substring(0, initial.length() - tail0.length()),
            after.substring(0, after.length() - tail1.length()),
            "the code part must not change with state");
    }

    @Test
    void callBeforeDeployFails() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        String pkhHex = HexFormat.of().formatHex(Hash160.hash160(signer.pubKey()));
        RunarContract contract = new RunarContract(artifact, List.of(pkhHex));

        java.util.ArrayList<Object> args = new java.util.ArrayList<>();
        args.add(null); args.add(null);
        IllegalStateException ex = assertThrows(IllegalStateException.class,
            () -> contract.call("unlock", args, null, provider, signer));
        assertTrue(ex.getMessage().contains("not been deployed"));
    }

    @Test
    void callRejectsUnknownMethod() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        String pkhHex = HexFormat.of().formatHex(Hash160.hash160(signer.pubKey()));
        RunarContract contract = new RunarContract(artifact, List.of(pkhHex));

        contract.setCurrentUtxo(new UTXO("ab".repeat(32), 0, 10_000L, contract.lockingScript()));
        // Phase A5 non-vacuity: the fail-closed MockProvider must also know the
        // outpoint this call spends — injecting it straight into the contract
        // bypasses the provider, which would then have nothing to check.
        provider.addKnownOutpoint(new UTXO("ab".repeat(32), 0, 10_000L, contract.lockingScript()));
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
            () -> contract.call("nonExistent", List.of(), null, provider, signer));
        assertTrue(ex.getMessage().contains("not found"));
    }

    @Test
    void deployUpdatesCurrentUtxo() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        // Seed the provider with a funding UTXO for the signer's address.
        provider.addUtxo(signer.address(),
            new UTXO("99".repeat(32), 0, 100_000L, p2pkhScriptFor(signer.address())));

        String pkhHex = HexFormat.of().formatHex(Hash160.hash160(signer.pubKey()));
        RunarContract contract = new RunarContract(artifact, List.of(pkhHex));
        assertNull(contract.currentUtxo(), "no UTXO before deploy");

        RunarContract.DeployOutcome out = contract.deploy(provider, signer, 5_000L, signer.address());
        assertNotNull(out.txid());
        assertNotNull(contract.currentUtxo(), "deploy must populate currentUtxo");
        assertEquals(out.txid(), contract.currentUtxo().txid());
        assertEquals(5_000L, contract.currentUtxo().satoshis());
    }

    @Test
    void callOnStatelessContractClearsCurrentUtxo() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();

        String pkhHex = HexFormat.of().formatHex(Hash160.hash160(signer.pubKey()));
        RunarContract contract = new RunarContract(artifact, List.of(pkhHex));
        contract.setCurrentUtxo(new UTXO("ab".repeat(32), 0, 10_000L, contract.lockingScript()));
        // Phase A5 non-vacuity: the fail-closed MockProvider must also know the
        // outpoint this call spends — injecting it straight into the contract
        // bypasses the provider, which would then have nothing to check.
        provider.addKnownOutpoint(new UTXO("ab".repeat(32), 0, 10_000L, contract.lockingScript()));

        // Call unlock(sig=null → auto-sign, pubKey=null → auto-fill from signer).
        java.util.ArrayList<Object> args = new java.util.ArrayList<>();
        args.add(null); args.add(null);
        contract.call("unlock", args, null, provider, signer);

        // Stateless terminal call: contract is fully consumed.
        assertNull(contract.currentUtxo(),
            "stateless contract must release currentUtxo after a terminal call");
    }

    @Test
    void inscriptionAttachesAndAffectsLockingScript() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        RunarContract contract = new RunarContract(artifact, List.of("00".repeat(20)));
        String before = contract.lockingScript();
        contract.withInscription(new Inscription("text/plain", "68656c6c6f"));
        String after = contract.lockingScript();
        assertNotEquals(before, after);
        assertNotNull(contract.inscription());
        assertEquals("text/plain", contract.inscription().contentType());
    }

    private static RunarArtifact loadArtifact(String classpathRel) throws Exception {
        Path resource = Path.of("src/test/resources/" + classpathRel);
        if (!Files.exists(resource)) {
            // Test was launched with a different working directory (e.g.,
            // gradle root); fall back to the classpath loader.
            try (var in = RunarContractTest.class.getClassLoader().getResourceAsStream(classpathRel)) {
                if (in == null) throw new IllegalStateException("missing fixture " + classpathRel);
                return RunarArtifact.fromJson(new String(in.readAllBytes()));
            }
        }
        return RunarArtifact.fromJson(Files.readString(resource));
    }

    // ------------------------------------------------------------------
    // fromUtxo / fromTxId — re-attach helpers (parity with Ruby/Go/TS/Rust/Python)
    // ------------------------------------------------------------------

    @Test
    void fromUtxoStatelessAttachesCurrentUtxo() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        RunarContract template = new RunarContract(artifact, List.of("00".repeat(20)));
        UTXO seed = new UTXO("11".repeat(32), 0, 7_500L, template.lockingScript());

        RunarContract reattached = RunarContract.fromUtxo(artifact, seed);

        assertNotNull(reattached.currentUtxo(), "fromUtxo must populate currentUtxo");
        assertEquals(seed.txid(), reattached.currentUtxo().txid());
        assertEquals(7_500L, reattached.currentUtxo().satoshis());
        assertSame(artifact, reattached.artifact());
    }

    @Test
    void fromUtxoStatefulReconstructsStateFromScript() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/stateful-counter.runar.json");
        // Build a contract with state=42, render its locking script, then
        // wrap that script in a UTXO and re-attach: the state field must
        // come back as 42 (not whatever the constructor default is).
        RunarContract original = new RunarContract(artifact, List.of(BigInteger.valueOf(42)));
        UTXO seed = new UTXO("22".repeat(32), 0, 1_500L, original.lockingScript());

        RunarContract reattached = RunarContract.fromUtxo(artifact, seed);

        assertNotNull(reattached.currentUtxo());
        // The stateful constructor seeds state from the constructor arg,
        // so the easiest invariant to assert is round-trip: re-rendering
        // the locking script from re-attached state must equal the seed.
        assertEquals(seed.scriptHex(), reattached.lockingScript(),
            "fromUtxo on stateful contract must reconstruct state so the "
                + "rendered locking script round-trips to the seed UTXO");
    }

    @Test
    void fromTxIdFetchesViaProviderAndDelegatesToFromUtxo() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        RunarContract template = new RunarContract(artifact, List.of("00".repeat(20)));
        UTXO seed = new UTXO("33".repeat(32), 1, 2_500L, template.lockingScript());
        MockProvider provider = new MockProvider();
        provider.addUtxo("ignored-address", seed);

        RunarContract reattached = RunarContract.fromTxId(artifact, seed.txid(), 1, provider);

        assertEquals(seed.txid(), reattached.currentUtxo().txid());
        assertEquals(1, reattached.currentUtxo().outputIndex());
        assertEquals(2_500L, reattached.currentUtxo().satoshis());
    }

    @Test
    void fromTxIdThrowsWhenProviderHasNoSuchUtxo() throws Exception {
        RunarArtifact artifact = loadArtifact("artifacts/basic-p2pkh.runar.json");
        MockProvider provider = new MockProvider();
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
            () -> RunarContract.fromTxId(artifact, "ff".repeat(32), 0, provider));
        assertTrue(ex.getMessage().contains("UTXO not found"));
    }

    private static String p2pkhScriptFor(String address) {
        // Address is a Base58Check-encoded hash160 + version byte; for the
        // mock provider we only need a script the SDK's UtxoSelector can
        // recognise. A trivial all-OP_0 script suffices because MockProvider
        // doesn't validate scripts.
        return "76a914" + "00".repeat(20) + "88ac";
    }
}
