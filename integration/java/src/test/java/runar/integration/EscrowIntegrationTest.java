package runar.integration;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import runar.integration.helpers.ContractCompiler;
import runar.integration.helpers.IntegrationBase;
import runar.integration.helpers.IntegrationWallet;
import runar.integration.helpers.NodeRejection;
import runar.integration.helpers.RpcProvider;
import runar.lang.sdk.RunarArtifact;
import runar.lang.sdk.RunarContract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * End-to-end regtest tests for {@code Escrow} — a stateless 2-of-3
 * contract where the release and refund paths each require two
 * signatures from the buyer/seller/arbiter triad.
 *
 * <p>Ported from {@code integration/python/test_escrow.py}. The
 * {@code release} and {@code refund} methods each take two
 * {@code Sig}s; the Java SDK fills both slots via the provided Signer
 * (which signs a single sighash twice — both checks must match the
 * respective pubkey baked into the locking script).
 */
class EscrowIntegrationTest extends IntegrationBase {

    @Test
    @DisplayName("release: seller + arbiter both sign — spend accepted")
    void release() {
        RunarArtifact artifact = ContractCompiler.compileRelative(
            "examples/ts/escrow/Escrow.runar.ts"
        );

        RpcProvider provider = new RpcProvider(rpc);
        IntegrationWallet deployer = IntegrationWallet.createFunded(rpc, 1.0);

        // All three parties share the same key for this happy-path test
        // so either release or refund will succeed. More realistic
        // multi-party flows use `prepareCall` / `finalizeCall` from the
        // Java SDK (exercised in the Python/Go suites; same API here).
        RunarContract contract = new RunarContract(
            artifact,
            List.of(deployer.pubKeyHex(), deployer.pubKeyHex(), deployer.pubKeyHex())
        );
        contract.deploy(provider, deployer.signer(), 5_000L);

        List<Object> args = new ArrayList<>();
        args.add(null); // sellerSig — auto-computed
        args.add(null); // arbiterSig — auto-computed
        RunarContract.CallOutcome out = contract.call(
            "release", args, null, provider, deployer.signer()
        );
        assertNotNull(out.txid());
        assertEquals(64, out.txid().length());
    }

    @Test
    @DisplayName("refund: buyer + arbiter both sign — spend accepted")
    void refund() {
        RunarArtifact artifact = ContractCompiler.compileRelative(
            "examples/ts/escrow/Escrow.runar.ts"
        );

        RpcProvider provider = new RpcProvider(rpc);
        IntegrationWallet deployer = IntegrationWallet.createFunded(rpc, 1.0);

        RunarContract contract = new RunarContract(
            artifact,
            List.of(deployer.pubKeyHex(), deployer.pubKeyHex(), deployer.pubKeyHex())
        );
        contract.deploy(provider, deployer.signer(), 5_000L);

        List<Object> args = new ArrayList<>();
        args.add(null);
        args.add(null);
        RunarContract.CallOutcome out = contract.call(
            "refund", args, null, provider, deployer.signer()
        );
        assertNotNull(out.txid());
    }

    @Test
    @DisplayName("release rejected by the node when either signature is wrong")
    void wrongSignerRejected() {
        RunarArtifact artifact = ContractCompiler.compileRelative(
            "examples/ts/escrow/Escrow.runar.ts"
        );

        RpcProvider provider = new RpcProvider(rpc);
        IntegrationWallet buyer = IntegrationWallet.create();
        IntegrationWallet wallet = IntegrationWallet.createFunded(rpc, 1.0);
        IntegrationWallet stranger = IntegrationWallet.create();

        // release needs BOTH the seller and the arbiter signature. One signer
        // produces both; an attacker who is neither left both checkSig guards
        // failing, so the second was never shown to matter. Each entry gets
        // exactly one key wrong: the seller's, then the arbiter's.
        // The keys are constructor arguments, so each spend deploys its own contract.
        Function<List<String>, RunarContract> lockTo = keys -> {
            RunarContract contract = new RunarContract(
                artifact, List.of(buyer.pubKeyHex(), keys.get(0), keys.get(1))
            );
            contract.deploy(provider, wallet.signer(), 5_000L);
            return contract;
        };
        String mine = wallet.pubKeyHex();
        String theirs = stranger.pubKeyHex();
        List<Object> args = new ArrayList<>();
        args.add(null);
        args.add(null);
        for (List<String> bad : List.of(List.of(theirs, mine), List.of(mine, theirs))) {
            NodeRejection.assertOnlyChangeRejected(provider, bad, List.of(mine, mine), lockTo, contract ->
                contract.call("release", args, null, provider, wallet.signer()));
        }
    }

    @Test
    @DisplayName("Java-surface Escrow matches TS reference")
    void javaSurfaceMatches() {
        RunarArtifact ts = ContractCompiler.compileRelative(
            "examples/ts/escrow/Escrow.runar.ts"
        );
        RunarArtifact java = ContractCompiler.compileRelative(
            "examples/java/src/main/java/runar/examples/escrow/Escrow.runar.java"
        );
        assertEquals(ts.scriptHex(), java.scriptHex());
    }
}
