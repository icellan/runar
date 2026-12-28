package runar.lang.sdk;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import runar.lang.runtime.WotsPlus;

/**
 * RFC 8391 WOTS+ hybrid wallet helper. Port of
 * {@code packages/runar-sdk/src/wots-plus-wallet.ts}; the behaviour is pinned
 * across SDKs by {@code conformance/sdk-wots-plus-wallet/}.
 *
 * <p>Builds and spends outputs of the hybrid ECDSA + WOTS+ wallet template
 * ({@code templates/post-quantum-wots-plus-wallet.json} on the classpath). No
 * compiler needed: the compiled artifact ships in the template.
 *
 * <p><b>ONE-TIME KEYS.</b> Each WOTS+ key (one leaf index) must sign exactly
 * one digest, ever. This helper is stateless and does NOT track used indices:
 * re-signing a spend of the same output after any change (a fee bump, a
 * different change output, a different funding input) produces a new ECDSA
 * signature, so a new digest, and a second WOTS+ signature under the same
 * key. Use a fresh index for every output, record each index once it has
 * signed, and never re-sign a changed transaction with it.
 */
public final class WotsPlusWallet {

    private WotsPlusWallet() {}

    private static final HexFormat HEX = HexFormat.of();
    private static final String TEMPLATE_RESOURCE = "runar/lang/sdk/templates/post-quantum-wots-plus-wallet.json";
    private static final BigInteger TWO_64 = BigInteger.ONE.shiftLeft(64);
    private static volatile String templateJson;

    /**
     * One WOTS+ key: leaf {@code index} of the XMSS tree (skSeed, pubSeed).
     * All byte fields are lowercase hex. {@code skSeed} is SECRET.
     *
     * @param publicKey     the 104-byte verifyWOTSPlus public key, pushed when spending
     * @param publicKeyHash sha256(publicKey): what the output's locking script commits to
     */
    public record Key(
        long index,
        String skSeed,
        String pubSeed,
        String otsAddress,
        String ltreeAddress,
        String publicKey,
        String publicKeyHash
    ) {
        @Override
        public String toString() {
            return "WotsPlusWallet.Key[index=" + index + ", publicKeyHash=" + publicKeyHash + "]";
        }
    }

    /** {@link #deriveKey(String, String, long, long, BigInteger)} with layer 0, tree 0. */
    public static Key deriveKey(String skSeed, String pubSeed, long index) {
        return deriveKey(skSeed, pubSeed, index, 0, BigInteger.ZERO);
    }

    /**
     * Derive the WOTS+ key at leaf {@code index} of the XMSS tree (skSeed,
     * pubSeed): OTS address type 0 and L-tree address type 1 with that index,
     * layer and tree.
     *
     * @throws IllegalArgumentException if a seed is not 32 bytes of hex, the
     *         index or layer is outside [0, 2^32), or the tree is outside [0, 2^64)
     */
    public static Key deriveKey(String skSeed, String pubSeed, long index, long layer, BigInteger tree) {
        byte[] sk = bytes(skSeed, 32, "WOTS+ skSeed");
        byte[] ps = bytes(pubSeed, 32, "WOTS+ pubSeed");
        if (index < 0 || index > 0xffffffffL) {
            throw new IllegalArgumentException("WOTS+ key index must be an integer in [0, 2^32), got " + index);
        }
        if (layer < 0 || layer > 0xffffffffL) {
            throw new IllegalArgumentException("XMSS layer must be an integer in [0, 2^32), got " + layer);
        }
        if (tree == null || tree.signum() < 0 || tree.compareTo(TWO_64) >= 0) {
            throw new IllegalArgumentException("XMSS tree address must fit in 64 bits, got " + tree);
        }
        byte[] ots = address(index, layer, tree.longValue(), 0);
        byte[] lt = address(index, layer, tree.longValue(), 1);
        byte[] pk = WotsPlus.keygen(sk, ps, ots, lt);
        return new Key(index, HEX.formatHex(sk), HEX.formatHex(ps), HEX.formatHex(ots), HEX.formatHex(lt),
            HEX.formatHex(pk), HEX.formatHex(sha256(pk)));
    }

    /** ADRS words 0..4, big-endian: layer, tree hi, tree lo, type, index. */
    private static byte[] address(long index, long layer, long tree, int type) {
        return ByteBuffer.allocate(20).putInt((int) layer).putLong(tree).putInt(type).putInt((int) index).array();
    }

    /**
     * A contract for a new wallet output: the template filled with
     * hash160(ECDSA pubkey) and sha256(WOTS+ public key). Deploy it as usual.
     *
     * @throws IllegalArgumentException if {@code ecdsaPubKeyHash} is not 20 bytes of hex
     */
    public static RunarContract contract(String ecdsaPubKeyHash, Key key) {
        bytes(ecdsaPubKeyHash, 20, "ecdsaPubKeyHash");
        bytes(key.publicKeyHash(), 32, "WOTS+ publicKeyHash");
        return new RunarContract(templateArtifact(), List.of(ecdsaPubKeyHash, key.publicKeyHash()));
    }

    /** The template's compiled artifact. */
    public static RunarArtifact templateArtifact() {
        return RunarArtifact.fromJson(templateJson());
    }

    private static String templateJson() {
        String t = templateJson;
        if (t != null) return t;
        try (InputStream in = WotsPlusWallet.class.getClassLoader().getResourceAsStream(TEMPLATE_RESOURCE)) {
            if (in == null) throw new IllegalStateException("WotsPlusWallet: template resource missing: " + TEMPLATE_RESOURCE);
            t = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        templateJson = t;
        return t;
    }

    /**
     * The WOTS+ signature the wallet pushes: {@code key} signing
     * sha256(ecdsaSig), {@code ecdsaSig} being DER followed by the sighash
     * byte. Spends the key: see ONE-TIME KEYS above.
     */
    public static byte[] signature(Key key, byte[] ecdsaSig) {
        return WotsPlus.sign(sha256(ecdsaSig), bytes(key.skSeed(), 32, "WOTS+ skSeed"),
            bytes(key.pubSeed(), 32, "WOTS+ pubSeed"), bytes(key.otsAddress(), 20, "WOTS+ otsAddress"));
    }

    /** {@link #spend(RunarContract, Key, Signer, Provider, CallOptions)} without options. */
    public static RunarContract.CallOutcome spend(RunarContract contract, Key key, Signer signer, Provider provider) {
        return spend(contract, key, signer, provider, null);
    }

    /**
     * Spend a deployed wallet output. {@code signer} holds the ECDSA key the
     * output commits to (hash160 of its public key); it also funds the
     * transaction unless {@code options.fundingSigner} names another key
     * (which then needs {@code options.changeAddress}).
     * ECDSA-signs input 0 with SIGHASH_ALL|FORKID (the SDK appends 0x41 to the
     * signer's DER), WOTS+-signs sha256(ecdsaSig) with {@code key}, and
     * broadcasts. Spends the key: see ONE-TIME KEYS above.
     *
     * @throws IllegalArgumentException if the signer returns anything but a
     *         strict DER signature (for example DER with its own sighash byte
     *         appended): the SDK would otherwise push a signature whose last
     *         byte is not the 0x41 the WOTS+ key is meant to have signed over
     */
    public static RunarContract.CallOutcome spend(
        RunarContract contract, Key key, Signer signer, Provider provider, CallOptions options
    ) {
        // Check the whole key before anything is signed.
        bytes(key.skSeed(), 32, "WOTS+ skSeed");
        bytes(key.pubSeed(), 32, "WOTS+ pubSeed");
        bytes(key.otsAddress(), 20, "WOTS+ otsAddress");
        bytes(key.publicKey(), WotsPlus.PUBKEY_BYTES, "WOTS+ publicKey");
        // spend(wotsSig, wotsPubKey, sig, pubKey): the WOTS+ signature is only
        // known after the ECDSA one, so it goes in as a same-length placeholder
        // and is supplied to finalizeCall as a late argument.
        List<Object> args = new ArrayList<>();
        args.add("00".repeat(WotsPlus.SIG_BYTES));
        args.add(key.publicKey());
        args.add(null);
        args.add(HEX.formatHex(signer.pubKey()));
        PreparedCall prepared = options == null
            ? contract.prepareCall("spend", args, provider, signer)
            : contract.prepareCallWithOptions("spend", args, options, provider, signer);
        if (!prepared.sigIndices().equals(List.of(2))) {
            throw new IllegalStateException("WotsPlusWallet.spend: expected one Sig slot at arg 2, got "
                + prepared.sigIndices());
        }
        // prepareCall's digest is the SIGHASH_ALL|FORKID BIP-143 digest of
        // input 0 over the whole locking script (stateless, no separator).
        byte[] der = signer.sign(prepared.sighashes().get(0), null);
        if (der == null || !StrictDer.isStrictDerSignature(der)) {
            throw new IllegalArgumentException(
                "WotsPlusWallet.spend: the signer did not return a strict DER signature. The SDK appends "
                    + "SIGHASH_ALL|FORKID (0x41) itself; any other trailing byte leaves outputs or inputs "
                    + "unbound by the ECDSA signature the WOTS+ key signs.");
        }
        byte[] ecdsaSig = java.util.Arrays.copyOf(der, der.length + 1);
        ecdsaSig[der.length] = (byte) RawTx.SIGHASH_ALL_FORKID;
        String wotsSig = HEX.formatHex(signature(key, ecdsaSig));
        return contract.finalizeCall(prepared, List.of(der), provider, Map.of(0, wotsSig));
    }

    private static byte[] bytes(String hex, int len, String what) {
        if (hex == null || hex.length() != len * 2) {
            throw new IllegalArgumentException(what + " must be " + len + " bytes of hex, got "
                + (hex == null ? "null" : (hex.length() / 2) + " bytes"));
        }
        try {
            return HEX.parseHex(hex);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(what + " must be " + len + " bytes of hex", e);
        }
    }

    private static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
