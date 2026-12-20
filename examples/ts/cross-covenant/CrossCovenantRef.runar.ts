import {
  SmartContract, assert, hash256, substr, bin2num,
} from 'runar-lang';
import type { ByteString, Sha256 } from 'runar-lang';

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
 */
class CrossCovenantRef extends SmartContract {
  /** hash256 digest of the complete referenced-output bytes (not of the locking script alone). */
  readonly sourceScriptHash: Sha256;

  constructor(sourceScriptHash: Sha256) {
    super(sourceScriptHash);
    this.sourceScriptHash = sourceScriptHash;
  }

  /**
   * Verify a referenced output and extract a 32-byte state root from it.
   *
   * @param referencedOutput - The exact bytes hashed against the digest. Opaque: no output framing is parsed or checked
   *                           (a serialized output, amount + varint + script, is hashed whole, amount included)
   * @param expectedStateRoot - The state root we expect to find in the referenced output
   * @param stateRootOffset - Byte offset from byte 0 of the hashed bytes (not script-relative) where the state root starts
   */
  public verifyAndExtract(
    referencedOutput: ByteString,
    expectedStateRoot: ByteString,
    stateRootOffset: bigint,
  ) {
    // Step 1: Hash the referenced output and verify it matches the committed hash256 digest.
    // This authenticates the bytes only; whether they came from the expected covenant, the origin depends on how the digest was obtained.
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
   * @param referencedOutput - The exact bytes hashed against the digest. Opaque: no output framing is parsed or checked
   * @param expectedValue - The numeric value we expect to find
   * @param valueOffset - Byte offset from byte 0 of the hashed bytes (not script-relative)
   * @param valueLen - Length in bytes of the numeric value
   */
  public verifyAndExtractNumeric(
    referencedOutput: ByteString,
    expectedValue: bigint,
    valueOffset: bigint,
    valueLen: bigint,
  ) {
    const outputHash = hash256(referencedOutput);
    assert(outputHash === this.sourceScriptHash);

    const valueBytes = substr(referencedOutput, valueOffset, valueLen);
    const value = bin2num(valueBytes);
    assert(value === expectedValue);
  }
}
