import {
  SmartContract, assert, checkSig, hash256, substr, bin2num,
} from 'runar-lang';
import type { ByteString, PubKey, Sha256, Sig } from 'runar-lang';

/**
 * CrossCovenantRef — Demonstrates reading another covenant's output.
 *
 * This pattern allows one covenant to verify data from a DIFFERENT
 * transaction's output, enabling cross-covenant communication on BSV.
 *
 * How it works:
 * 1. The unlocking script passes the referenced output data as a parameter
 * 2. The covenant hashes it and compares against a digest fixed at construction
 * 3. A match is byte authentication against that digest only; it does not show where the bytes came from
 *
 * This is NOT introspection of the current transaction (which OP_PUSH_TX
 * handles). It's verification of external data passed into the contract.
 *
 * Use cases (each also needs the digest bound to a real output, which this contract cannot check):
 * - Bridge covenant reading state covenant's state root
 * - Side-chain anchor verifying main-chain commitments
 * - Oracle covenant referencing price feed covenant's data
 *
 * Only the owner can spend: every method needs a signature by the owner key. Everything else the methods check
 * is public data, so without the signature anyone could take the funds. An ALL|FORKID signature commits to every
 * output, so a published witness cannot be reused in a transaction that pays someone else.
 *
 * THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone
 * who sees the spend can change the parts of the transaction the flag leaves out.
 */
class CrossCovenantRef extends SmartContract {
  /** hash256 digest of the complete referenced-output bytes (not of the locking script alone). */
  readonly sourceScriptHash: Sha256;
  /** The key that must sign every spend. */
  readonly owner: PubKey;

  constructor(sourceScriptHash: Sha256, owner: PubKey) {
    super(sourceScriptHash, owner);
    this.sourceScriptHash = sourceScriptHash;
    this.owner = owner;
  }

  /**
   * Verify a referenced output and extract a 32-byte state root from it.
   *
   * @param sig - The owner's signature over the spending transaction (ALL|FORKID)
   * @param referencedOutput - The exact bytes hashed against the digest. Opaque: no output framing is parsed or checked
   *                           (a serialized output, amount + varint + script, is hashed whole, amount included)
   * @param expectedStateRoot - The state root we expect to find in the referenced output
   * @param stateRootOffset - Byte offset from byte 0 of the hashed bytes (not script-relative) where the state root starts
   */
  public verifyAndExtract(
    sig: Sig,
    referencedOutput: ByteString,
    expectedStateRoot: ByteString,
    stateRootOffset: bigint,
  ) {
    // Only the owner can spend.
    assert(checkSig(sig, this.owner));

    // Step 1: Hash the referenced output and verify it matches the committed hash256 digest.
    // This authenticates the bytes only; whether they came from the expected covenant depends on how the digest was obtained.
    const outputHash = hash256(referencedOutput);
    assert(outputHash === this.sourceScriptHash);

    // Step 2: Extract the state root from the referenced output.
    // The caller provides the offset where the state root lives within the output.
    const stateRoot = substr(referencedOutput, stateRootOffset, 32n);

    // Step 3: Verify the extracted state root matches the expected value.
    assert(stateRoot === expectedStateRoot);
  }

  /**
   * Verify a referenced output and extract a numeric value from it.
   *
   * @param sig - The owner's signature over the spending transaction (ALL|FORKID)
   * @param referencedOutput - The exact bytes hashed against the digest. Opaque: no output framing is parsed or checked
   * @param expectedValue - The numeric value we expect to find
   * @param valueOffset - Byte offset from byte 0 of the hashed bytes (not script-relative)
   * @param valueLen - Length in bytes of the numeric value
   */
  public verifyAndExtractNumeric(
    sig: Sig,
    referencedOutput: ByteString,
    expectedValue: bigint,
    valueOffset: bigint,
    valueLen: bigint,
  ) {
    // Only the owner can spend.
    assert(checkSig(sig, this.owner));

    const outputHash = hash256(referencedOutput);
    assert(outputHash === this.sourceScriptHash);

    const valueBytes = substr(referencedOutput, valueOffset, valueLen);
    const value = bin2num(valueBytes);
    assert(value === expectedValue);
  }
}
