import { SmartContract, assert, blake3Compress, blake3Hash } from 'runar-lang';
import type { ByteString } from 'runar-lang';

/**
 * Blake3Test — A stateless contract demonstrating the built-in BLAKE3 hash
 * primitives available in Runar.
 *
 * **What is BLAKE3?**
 * BLAKE3 is a modern cryptographic hash function published in 2020, designed as
 * the successor to BLAKE2. It is based on the Bao tree hashing mode and uses a
 * compression function derived from BLAKE2s with reduced rounds (7 instead of
 * 10). BLAKE3 produces a 256-bit (32-byte) digest and is designed for speed,
 * security, and parallelism. Its compression function operates on a 16-word
 * (64-byte) internal state using a series of quarter-round "G" mixing calls.
 *
 * **How BLAKE3 compression works (blake3Compress):**
 * The core primitive is a single compression function invocation. It takes:
 * - A 32-byte chaining value (8 x 32-bit words)
 * - A 64-byte message block (16 x 32-bit words)
 *
 * The compression initializes a 16-word state from the chaining value, the
 * BLAKE3 initialization vector (IV), a counter (hardcoded to 0), the block
 * length, and domain separation flags. It then runs 7 rounds, each consisting
 * of 8 quarter-round G function calls (4 column mixing + 4 diagonal mixing).
 * Between rounds, the message words are permuted. The final output XORs the
 * first 8 state words with the last 8 to produce the 32-byte hash.
 *
 * The G function performs:
 *   a = a + b + mx
 *   d = (d ^ a) >>> 16
 *   c = c + d
 *   b = (b ^ c) >>> 12
 *   a = a + b + my
 *   d = (d ^ a) >>> 8
 *   c = c + d
 *   b = (b ^ c) >>> 7
 *
 * The compiled Bitcoin Script for blake3Compress is approximately 10,000
 * opcodes (~11 KB), making it practical for on-chain hash verification.
 *
 * **How blake3Hash works:**
 * `blake3Hash(message)` is a convenience wrapper for single-block hashing. It
 * zero-pads the message to 64 bytes and calls the compression function with
 * the BLAKE3 IV as the chaining value. The parameters are:
 * - blockLen = the real message length (0 to 64), as in standard BLAKE3
 * - flags = 11 (CHUNK_START | CHUNK_END | ROOT)
 * - counter = 0
 *
 * This means blake3Hash handles messages up to 64 bytes in a single
 * compression call. Longer messages are not supported, and blake3Compress
 * cannot extend it: its counter, blockLen and flags are fixed.
 *
 * **BLAKE3 IV (big-endian hex):**
 * `6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19`
 * (These are the same fractional-part constants used by SHA-256.)
 *
 * **Use cases:**
 * - Proof-of-work verification: verify that a preimage hashes to a target
 * - Hash-locked payments: lock funds to a BLAKE3 preimage (alternative to SHA-256)
 * - Commitment schemes: commit to a value with BLAKE3, reveal later
 * - Data integrity: verify that on-chain data matches an expected digest
 * - Hybrid hash protocols: combine BLAKE3 with SHA-256 for defense in depth
 *
 * This contract is stateless (`SmartContract`), so each method is an
 * independent spending condition. The `expected` property is baked into the
 * locking script at deployment time.
 */
class Blake3Test extends SmartContract {
  /**
   * The expected 32-byte BLAKE3 digest. Set at deployment time as part of the
   * locking script. Each spending method computes a BLAKE3 hash from unlocking
   * arguments and asserts it matches this value.
   */
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  // -------------------------------------------------------------------
  // Low-level compression
  // -------------------------------------------------------------------

  /**
   * Verify a BLAKE3 compression function invocation.
   *
   * Computes `blake3Compress(chainingValue, block)` and asserts the 32-byte
   * result matches `this.expected`. This is the raw compression primitive —
   * the caller provides both the chaining value and the full 64-byte block.
   *
   * The compression uses hardcoded parameters:
   * - counter = 0 (first and only chunk)
   * - blockLen = 64 (full block)
   * - flags = 11 (CHUNK_START | CHUNK_END | ROOT)
   *
   * Use this method only for one full 64-byte block compressed as a
   * single-chunk root. It cannot chain blocks or compress BLAKE3 tree parent
   * nodes: the counter, block length and flags cannot be supplied.
   *
   * @param chainingValue - 32-byte chaining value (the BLAKE3 IV gives the
   *   standard digest of a 64-byte message; any other value gives a
   *   non-standard result)
   * @param block - 64-byte message block (padding a shorter message does not
   *   give its standard digest, since blockLen stays 64; use blake3Hash)
   */
  public verifyCompress(chainingValue: ByteString, block: ByteString) {
    const result = blake3Compress(chainingValue, block);
    assert(result === this.expected);
  }

  // -------------------------------------------------------------------
  // Convenience single-block hash
  // -------------------------------------------------------------------

  /**
   * Verify a BLAKE3 hash of a message up to 64 bytes.
   *
   * Computes `blake3Hash(message)` and asserts the 32-byte result matches
   * `this.expected`. This is the high-level convenience function — it
   * automatically zero-pads the message to 64 bytes and uses the BLAKE3 IV
   * as the chaining value.
   *
   * This is the simplest way to verify a BLAKE3 hash on-chain. The spender
   * provides the preimage (message) and the script verifies it hashes to
   * the expected digest baked into the locking script.
   *
   * Equals blake3Compress(BLAKE3_IV, message) only for a 64-byte message;
   * a shorter message uses its own length as blockLen.
   *
   * Note: the real message length is used as blockLen, so for messages of 0
   * to 64 bytes the digest equals the standard BLAKE3 digest and can be
   * checked against off-chain BLAKE3 libraries. Longer messages are not
   * supported; blake3Compress cannot extend this (it has fixed parameters
   * and no blockLen argument).
   *
   * @param message - The message to hash (up to 64 bytes; will be zero-padded)
   */
  public verifyHash(message: ByteString) {
    const result = blake3Hash(message);
    assert(result === this.expected);
  }
}
