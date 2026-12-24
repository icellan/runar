pragma runar ^0.1.0;

/// @title Blake3Test
/// @notice A stateless contract demonstrating BLAKE3 hash primitives in Runar.
/// @dev BLAKE3 is a cryptographic hash function that is significantly faster
/// than SHA-256 while maintaining strong security guarantees. Runar provides
/// two BLAKE3 built-in functions that compile into inlined Bitcoin Script
/// opcodes for on-chain hash verification.
///
/// BLAKE3 internals:
///   - Hashes 64-byte blocks, 16 per 1024-byte chunk, combined by a binary tree
///   - Each block is processed by the BLAKE3 compression function
///   - The compression function mixes a 32-byte chaining value with a 64-byte
///     block using 7 rounds of the BLAKE3 G mixing function
///   - The standard IV (initialization vector) is:
///     6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19
///     (same as the first 8 words of SHA-256's IV, derived from sqrt(2..9))
///
/// The 2 BLAKE3 primitives:
///   blake3Compress(chainingValue, block) — single-block compression
///   blake3Hash(message) — full hash for messages up to 64 bytes
///
/// blake3Compress takes a 32-byte chaining value and a 64-byte block,
/// returning the 32-byte compressed output. Counter, block length and flags
/// are fixed (0, 64, CHUNK_START|CHUNK_END|ROOT), so it cannot build trees.
///
/// blake3Hash computes the full BLAKE3 hash of a message (up to 64 bytes),
/// handling IV initialization, padding, and domain flags internally. This is
/// the simplest way to verify a BLAKE3 hash on-chain.
///
/// This contract is stateless (SmartContract), so each method is an
/// independent spending condition. No signature checks are performed.
contract Blake3Test is SmartContract {
    /// @notice The expected hash output (32 bytes).
    /// @dev Set at deployment time; each spending method verifies its computed
    /// result against this value.
    ByteString immutable expected;

    /// @param _expected The expected BLAKE3 output (32-byte hash)
    constructor(ByteString _expected) {
        expected = _expected;
    }

    /// @notice Verify a single BLAKE3 compression invocation.
    /// @dev Compresses a 64-byte block using the given 32-byte chaining value
    /// and asserts the result matches the stored expected hash. Counter, block
    /// length and flags are fixed (single-chunk root), so it cannot chain blocks.
    /// @param chainingValue The 32-byte chaining value (e.g., the BLAKE3 IV)
    /// @param block The 64-byte data block to compress
    function verifyCompress(ByteString chainingValue, ByteString block) public {
        ByteString result = blake3Compress(chainingValue, block);
        require(result == this.expected);
    }

    /// @notice Verify a full BLAKE3 hash of a message.
    /// @dev Computes blake3Hash(message) and asserts the result matches the
    /// stored expected hash. The message must be at most 64 bytes. This is the
    /// simplest on-chain BLAKE3 verification: deploy with the expected digest,
    /// then spend by providing the preimage.
    /// @param message The message to hash (up to 64 bytes)
    function verifyHash(ByteString message) public {
        ByteString result = blake3Hash(message);
        require(result == this.expected);
    }
}
