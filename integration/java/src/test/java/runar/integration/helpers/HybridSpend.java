package runar.integration.helpers;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.List;
import java.util.function.UnaryOperator;

import runar.lang.runtime.MockCrypto;
import runar.lang.sdk.RunarArtifact;
import runar.lang.sdk.RunarContract;
import runar.lang.sdk.ScriptUtils;
import runar.lang.sdk.SimulatedSpend;
import runar.lang.sdk.UTXO;
import runar.lang.types.ByteString;

/**
 * Spends the hybrid wallets (P256Wallet, P384Wallet, PostQuantumWallet,
 * SPHINCSWallet) on the node.
 *
 * <p>They lock to {@code (hash160(ecdsaPubKey), hash160(secondPk))} and need a
 * second signature over the ECDSA signature bytes. {@code contract.call()}
 * cannot drive that: it only produces the ECDSA signature after the other
 * arguments are fixed. So the transaction is built by hand: one input (the
 * contract UTXO), one P2PKH output, unlocked by
 * {@code <secondSig> <secondPk> <ecdsaSig> <ecdsaPubKey>}.
 */
public final class HybridSpend {

    private static final long SATOSHIS = 50_000L;
    private static final int SIGHASH_ALL_FORKID = 0x41;

    private HybridSpend() {}

    /**
     * Deploy {@code source}, then have the node refuse a valid ECDSA signature
     * the second key never authorised (its signature is genuine but covers other
     * bytes, so only the second verifier can refuse it) and accept the honest
     * spend of the same UTXO.
     */
    public static void assertOnlyChangeRejected(
        RpcClient rpc, String source, byte[] secondPk, UnaryOperator<byte[]> secondSign
    ) {
        RunarArtifact artifact = ContractCompiler.compileRelative(source);
        RpcProvider provider = new RpcProvider(rpc);
        IntegrationWallet wallet = IntegrationWallet.createFunded(rpc, 1.0);

        List<Object> ctorArgs = List.of(wallet.pubKeyHash(), MockCrypto.hash160(new ByteString(secondPk)).toHex());
        UTXO utxo = new RunarContract(artifact, ctorArgs)
            .deploy(provider, wallet.signer(), SATOSHIS).deployedUtxo();

        SimulatedSpend.Out out = new SimulatedSpend.Out(
            utxo.satoshis() - 1_000L, "76a914" + wallet.pubKeyHash() + "88ac");
        // The unlocking script is not part of the BIP-143 preimage, so this
        // signature stays valid whatever is pushed next to it.
        byte[] der = wallet.signer().sign(MockCrypto.hash256(SimulatedSpend.preimage(
            artifact, "spend", ctorArgs, utxo.scriptHex(), List.of(out),
            1, utxo.txid(), utxo.outputIndex(), utxo.satoshis(), 0xffffffffL, 0, SIGHASH_ALL_FORKID)), null);
        byte[] ecdsaSig = Arrays.copyOf(der, der.length + 1);
        ecdsaSig[der.length] = SIGHASH_ALL_FORKID;
        byte[] other = ecdsaSig.clone();
        other[0] ^= (byte) 0xff;

        NodeRejection.assertOnlyChangeRejected(provider, other, ecdsaSig, message -> {
            String unlock = push(secondSign.apply(message)) + push(secondPk)
                + push(ecdsaSig) + ScriptUtils.encodePushData(wallet.pubKeyHex());
            provider.broadcastRaw("0100000001"
                + ScriptUtils.reverseHex(utxo.txid()) + ScriptUtils.toLittleEndian32(utxo.outputIndex())
                + ScriptUtils.encodeVarInt(unlock.length() / 2) + unlock + "ffffffff"
                + "01" + ScriptUtils.toLittleEndian64(out.satoshis())
                + ScriptUtils.encodeVarInt(out.scriptHex().length() / 2) + out.scriptHex()
                + "00000000");
        });
    }

    /** {@link #assertOnlyChangeRejected} with a fresh key on a JDK NIST curve (raw r||s, SHA-256). */
    public static void assertOnlyChangeRejectedNist(RpcClient rpc, String source, String curve)
        throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec(curve));
        KeyPair kp = gen.generateKeyPair();
        ECPublicKey pub = (ECPublicKey) kp.getPublic();
        int coordLen = (pub.getParams().getCurve().getField().getFieldSize() + 7) / 8;
        String x = pub.getW().getAffineX().toString(16);
        String compressed = (pub.getW().getAffineY().testBit(0) ? "03" : "02")
            + "0".repeat(coordLen * 2 - x.length()) + x;

        assertOnlyChangeRejected(rpc, source, ScriptUtils.hexToBytes(compressed), message -> {
            try {
                Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
                s.initSign(kp.getPrivate());
                s.update(message);
                return s.sign();
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        });
    }

    private static String push(byte[] data) {
        return ScriptUtils.encodePushData(ScriptUtils.bytesToHex(data));
    }
}
