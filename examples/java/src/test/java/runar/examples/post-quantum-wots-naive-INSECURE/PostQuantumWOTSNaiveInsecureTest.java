package runar.examples.postquantumwotsnaiveinsecure;

import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.runtime.MockCrypto;
import runar.lang.types.ByteString;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PostQuantumWOTSNaiveInsecureTest {

    @Test
    void contractInstantiates() {
        ByteString pk = ByteString.fromHex("00".repeat(32));
        PostQuantumWOTSNaiveInsecure c = new PostQuantumWOTSNaiveInsecure(pk);
        assertNotNull(c);
        assertEquals(pk, c.pubkey);
    }

    // F-0856: the example used to only instantiate the contract (with a 32-byte
    // key the real verifier would reject) and never called spend. The
    // simulator runs MockCrypto.verifyWOTS, a REAL WOTS+ verifier, so these
    // are genuine accept and reject rows, not shape checks.

    private static byte[][] keypair() {
        byte[] seed = "naive-wots-insecure-test-seed-1".getBytes();
        byte[] pubSeed = new byte[32];
        for (int i = 0; i < 32; i++) pubSeed[i] = (byte) i;
        byte[][] keys = MockCrypto.wotsKeygenDeterministic(seed, pubSeed);
        return new byte[][] { keys[0], keys[1], pubSeed };
    }

    @Test
    void spendAcceptsAValidSignature() {
        byte[][] k = keypair();
        byte[] msg = "naive wots spend".getBytes();
        byte[] sig = MockCrypto.wotsSign(msg, k[0], k[2]);
        PostQuantumWOTSNaiveInsecure c = new PostQuantumWOTSNaiveInsecure(new ByteString(k[1]));
        ContractSimulator sim = ContractSimulator.stateless(c);
        assertDoesNotThrow(() -> sim.call("spend", new ByteString(msg), new ByteString(sig)));
    }

    @Test
    void spendRejectsATamperedSignature() {
        byte[][] k = keypair();
        byte[] msg = "naive wots spend".getBytes();
        byte[] sig = MockCrypto.wotsSign(msg, k[0], k[2]);
        // The untampered signature is valid, so the only change below is the flipped byte.
        PostQuantumWOTSNaiveInsecure c = new PostQuantumWOTSNaiveInsecure(new ByteString(k[1]));
        ContractSimulator sim = ContractSimulator.stateless(c);
        assertDoesNotThrow(() -> sim.call("spend", new ByteString(msg), new ByteString(sig)));

        byte[] tampered = sig.clone();
        tampered[tampered.length - 1] ^= (byte) 0xff;
        AssertionError err = assertThrows(
            AssertionError.class,
            () -> sim.call("spend", new ByteString(msg), new ByteString(tampered))
        );
        assertEquals("Rúnar contract assertion failed", err.getMessage());
    }

    @Test
    void spendRejectsASignatureOverADifferentMessage() {
        byte[][] k = keypair();
        byte[] sig = MockCrypto.wotsSign("naive wots spend".getBytes(), k[0], k[2]);
        PostQuantumWOTSNaiveInsecure c = new PostQuantumWOTSNaiveInsecure(new ByteString(k[1]));
        ContractSimulator sim = ContractSimulator.stateless(c);
        assertThrows(
            AssertionError.class,
            () -> sim.call("spend", new ByteString("a different message".getBytes()), new ByteString(sig))
        );
    }
}
