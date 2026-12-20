package runar.examples.p384wallet;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Addr;
import runar.lang.types.ByteString;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;
import static runar.lang.Builtins.hash160;
import static runar.lang.Builtins.verifyECDSA_P384;

/**
 * P384Wallet -- Hybrid secp256k1 + NIST P-384 wallet.
 *
 * <h2>Security model: two-layer authentication</h2>
 * <p>This contract binds a spend to two independent keys living on
 * different elliptic curves:
 * <ol>
 *   <li>secp256k1 {@code OP_CHECKSIG} proves the signature commits to the transaction fields its sighash type covers
 *       (SIGHASH_ALL|FORKID 0x41: every input outpoint and every output); the contract does not restrict the type byte.</li>
 *   <li>P-384 ECDSA verifies the secp256k1 signature bytes -- proving the
 *       transaction was also authorized by the P-384 (NIST / high-
 *       assurance HSM) key holder.</li>
 * </ol>
 *
 * <p>The secp256k1 signature bytes ARE the message that P-384 signs. This
 * lets a FIPS-140 validated HSM (which often speaks P-384) gate Bitcoin
 * spending without any new opcode.
 *
 * <p>WARNING: verifyECDSA_P384 hashes the message with SHA-256, not SHA-384.
 * The script computes e = SHA-256(msg), all 32 bytes, as a big-endian
 * integer with no truncation. Here msg is exactly the bytes passed as `sig`
 * (on chain: the DER signature plus its sighash-type byte). Bitcoin Script
 * has no SHA-384: it is SHA-512-based and needs 64-bit words (issue #137).
 * The P-384 signer must use ECDSA-with-SHA-256 (SHA256withECDSA) on the
 * P-384 key over those raw bytes, or raw ECDSA over their 32-byte SHA-256
 * digest; do not pre-hash the bytes handed to the contract.
 * Standard SHA384withECDSA / ecdsa-with-SHA384 signatures never verify, so
 * an HSM or key policy that only allows SHA-384 with P-384 can never spend
 * this output. Confirm the signer can do SHA-256 on a P-384 key before
 * funding. See docs/language-reference.md (verifyECDSA_* notes).
 *
 * WARNING: the P-384 signature is malleable. verifyECDSA_P384 accepts both
 * (r, s) and (r, n - s); it does not enforce low-S. The P-384 signature
 * sits in the unlocking script and the secp256k1 sighash does not cover it,
 * so anyone relaying the spend can replace s with n - s and broadcast an
 * equally valid transaction with a different txid. The spend still pays the
 * same outputs (only s changes), but do not track
 * or deduplicate an unconfirmed spend by txid, and never use the P-384
 * signature bytes as a unique id or nullifier. See
 * docs/language-reference.md (verifyECDSA_* notes).
 *
 * <h2>Constructor</h2>
 * <ul>
 *   <li>{@code ecdsaPubKeyHash} ({@link Addr}, readonly) -- HASH160 of the
 *       compressed secp256k1 public key (20 bytes).</li>
 *   <li>{@code p384PubKeyHash} ({@link ByteString}, readonly) -- HASH160 of
 *       the 49-byte compressed P-384 public key (20 bytes).</li>
 * </ul>
 *
 * <h2>Locking script layout</h2>
 * <pre>
 *   Unlocking: &lt;p384Sig(96B)&gt; &lt;p384PubKey(49B)&gt; &lt;ecdsaSig(~72B)&gt; &lt;ecdsaPubKey(33B)&gt;
 *
 *   Locking:
 *     // --- secp256k1 verification (P2PKH) ---
 *     OP_OVER OP_TOALTSTACK
 *     OP_DUP OP_HASH160 &lt;ecdsaPubKeyHash&gt; OP_EQUALVERIFY OP_CHECKSIG OP_VERIFY
 *     // --- P-384 pubkey commitment ---
 *     OP_DUP OP_HASH160 &lt;p384PubKeyHash&gt; OP_EQUALVERIFY
 *     // --- P-384 verification (verifyECDSA_P384 inline) ---
 *     OP_FROMALTSTACK OP_ROT OP_ROT
 *     &lt;verifyECDSA_P384 inline&gt;
 * </pre>
 *
 * <p>The compiled wallet locking script is 1,958,727 bytes (the P-256 wallet:
 * 955,755 bytes), measured with the TypeScript compiler, constant folding off
 * (on gives the same bytes). Nearly all of it is the inline verifier, larger
 * than P-256 because of 48-byte coordinates and the bigger field prime. That
 * is far over the 500,000-byte default per-script relay policy of a BSV node;
 * see docs/language-reference.md (Script size and relay policy). It still fits
 * well within BSV's 32 MB stack memory limit.
 *
 * <h2>Parameter sizes</h2>
 * <ul>
 *   <li>{@code p384Sig}: 96 bytes (raw big-endian r[48] || s[48], not DER).</li>
 *   <li>{@code p384PubKey}: 49 bytes (02/03 prefix + x[48]).</li>
 *   <li>{@code ecdsaSig}: ~72 bytes.</li>
 *   <li>{@code ecdsaPubKey}: 33 bytes.</li>
 * </ul>
 *
 * <p>Ports {@code examples/go/p384-wallet/P384Wallet.runar.go}; peer to
 * {@code P256Wallet}, {@code SPHINCSWallet}, and {@code PostQuantumWallet}.
 */
class P384Wallet extends SmartContract {

    @Readonly Addr ecdsaPubKeyHash;
    @Readonly ByteString p384PubKeyHash;

    P384Wallet(Addr ecdsaPubKeyHash, ByteString p384PubKeyHash) {
        super(ecdsaPubKeyHash, p384PubKeyHash);
        this.ecdsaPubKeyHash = ecdsaPubKeyHash;
        this.p384PubKeyHash = p384PubKeyHash;
    }

    @Public
    void spend(ByteString p384Sig, ByteString p384PubKey, Sig sig, PubKey pubKey) {
        assertThat(hash160(pubKey).equals(ecdsaPubKeyHash));
        assertThat(checkSig(sig, pubKey));

        assertThat(hash160(p384PubKey).equals(p384PubKeyHash));
        assertThat(verifyECDSA_P384(sig, p384Sig, p384PubKey));
    }
}
