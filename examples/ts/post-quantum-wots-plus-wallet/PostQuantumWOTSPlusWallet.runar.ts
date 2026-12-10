import { SmartContract, assert, hash160, sha256, checkSig, verifyWOTSPlus } from 'runar-lang';
import type { ByteString, Sig, PubKey, Addr, Sha256 } from 'runar-lang';

/**
 * Hybrid ECDSA + RFC 8391 WOTS+ post-quantum wallet.
 *
 * Same two-layer model as PostQuantumWallet, on the standard scheme:
 *
 * 1. ECDSA binds the spend to this transaction (OP_CHECKSIG over the sighash
 *    preimage).
 * 2. WOTS+ proves the ECDSA signature was authorized by the WOTS+ key holder:
 *    the key signs SHA-256 of the ECDSA signature bytes. verifyWOTSPlus takes
 *    a 32-byte digest and does not hash in-script, so the contract does.
 *
 * verifyWOTSPlus is RFC 8391 WOTSP-SHA2_256 byte for byte, and its public key
 * commits to an XMSS leaf (pubSeed || OTS address || L-tree address || leaf,
 * 104 bytes), so a one-time key taken from an XMSS tree verifies unchanged.
 * Only SHA-256 of that key is stored (wotsPubKeyHash, 32 bytes); the key is
 * revealed at spend time. SHA-256, not HASH160: a 160-bit commitment would give
 * a quantum attacker a ~2^80 (Grover) second-preimage search on the key, below
 * the 2^128 level of WOTSP-SHA2_256 itself.
 *
 * Usage rules — breaking either can lose the funds once ECDSA is broken:
 *  - ONE-TIME KEY: lock exactly one UTXO per WOTS+ key and produce exactly one
 *    WOTS+ signature with it, ever. Funding the same script twice, or
 *    re-signing the same UTXO (fee bump, changed outputs, rebroadcast with a
 *    fresh ECDSA nonce), reveals a second signature under the key; an attacker
 *    who can forge ECDSA can then grind an ECDSA signature whose SHA-256 is
 *    covered by the revealed chains.
 *  - SIGHASH_ALL|FORKID: sign the ECDSA part with ALL. The WOTS+ signature only
 *    binds what the ECDSA signature commits to; under NONE / SINGLE /
 *    ANYONECANPAY anyone relaying the transaction can reuse both signatures
 *    with different outputs. The contract does not pin the flag (as with
 *    P2PKH), so this is on the signer.
 *
 * Unlocking: <wotsSig(2144B)> <wotsPubKey(104B)> <ecdsaSig(~72B)> <ecdsaPubKey(33B)>
 * Locking script: ~40 KB (three SHA-256 per WOTS+ chain step, plus the L-tree).
 */
class PostQuantumWOTSPlusWallet extends SmartContract {
  readonly ecdsaPubKeyHash: Addr;
  readonly wotsPubKeyHash: Sha256;

  constructor(ecdsaPubKeyHash: Addr, wotsPubKeyHash: Sha256) {
    super(ecdsaPubKeyHash, wotsPubKeyHash);
    this.ecdsaPubKeyHash = ecdsaPubKeyHash;
    this.wotsPubKeyHash = wotsPubKeyHash;
  }

  public spend(wotsSig: ByteString, wotsPubKey: ByteString, sig: Sig, pubKey: PubKey) {
    // Step 1: ECDSA — binds the spend to this transaction
    assert(hash160(pubKey) === this.ecdsaPubKeyHash);
    assert(checkSig(sig, pubKey));

    // Step 2: RFC 8391 WOTS+ over SHA-256(ecdsaSig)
    assert(sha256(wotsPubKey) === this.wotsPubKeyHash);
    assert(verifyWOTSPlus(sha256(sig), wotsSig, wotsPubKey));
  }
}
