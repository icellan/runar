import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ScriptExecutionContract, TestContract } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'Blake3Test.runar.sol'), 'utf8');
const FILE_NAME = 'Blake3Test.runar.sol';

// BLAKE3 IV as a chaining value: the standard IV encoded little-endian (a
// 4-byte Bitcoin Script byte-string is a little-endian 32-bit word).
const BLAKE3_IV = '67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b';

// Standard BLAKE3 compress(IV, all-zero 64-byte block, blockLen=64, flags=11),
// which also equals blake3Hash of a 64-byte all-zero message.
const BLAKE3_HASH_OF_ZEROS = '4d006976636a8696d909a630a4081aad4d7c50f81afdee04020bf05086ab6a55';

// All-zero 64-byte block
const ZERO_BLOCK = '00'.repeat(64);

describe('Blake3Test (Solidity)', () => {
  it('verifyCompress succeeds with correct chaining value and block', () => {
    const contract = ScriptExecutionContract.fromSource(source, {
      expected: BLAKE3_HASH_OF_ZEROS,
    }, FILE_NAME);
    const result = contract.execute('verifyCompress', [BLAKE3_IV, ZERO_BLOCK]);
    expect(result.success).toBe(true);
  });

  it('verifyHash succeeds with correct message', () => {
    const contract = ScriptExecutionContract.fromSource(source, {
      expected: BLAKE3_HASH_OF_ZEROS,
    }, FILE_NAME);
    const result = contract.execute('verifyHash', [ZERO_BLOCK]);
    expect(result.success).toBe(true);
  });

  it('verifyCompress fails with wrong expected hash', () => {
    const wrongHash = 'ff'.repeat(32);
    const contract = ScriptExecutionContract.fromSource(source, {
      expected: wrongHash,
    }, FILE_NAME);
    const result = contract.execute('verifyCompress', [BLAKE3_IV, ZERO_BLOCK]);
    expect(result.success).toBe(false);
  });

  it('verifyHash fails with wrong expected hash', () => {
    const wrongHash = 'ff'.repeat(32);
    const contract = ScriptExecutionContract.fromSource(source, {
      expected: wrongHash,
    }, FILE_NAME);
    const result = contract.execute('verifyHash', [ZERO_BLOCK]);
    expect(result.success).toBe(false);
  });
});

// F-1032: short-message semantics, executed on the EMITTED script. Every other Script
// execution of verifyHash here uses a 64-byte message, where "block_len = actual length"
// and "block_len fixed at 64" give the same digest. These rows use messages whose lengths
// differ but whose zero-padded 64-byte blocks are identical, so they separate the two.
//
// The pinned digests are the standard BLAKE3 hashes of 32 and 64 zero bytes, taken from
// an independent implementation (lukechampine.com/blake3 v1.4.1, via a throwaway Go
// program); the 32-byte one is also the digest pinned by the Go and Rust example tests.
// Standard BLAKE3 uses the true message length as block_len, so
//   32 zero bytes -> 2ada83c1...  (block_len 32)
//   64 zero bytes -> 4d006976...  (block_len 64; equals blake3Compress(IV, zero block))
// and a message of 33 zero bytes pads to the same block as 32 but is a different message.
// Proves: the compiled verifyHash agrees with the host/test model and with standard
// BLAKE3 for these lengths, and does not collapse padded-identical messages. Does not
// prove other short lengths (1..31, 34..63).
const HASH_32_ZEROS = '2ada83c1819a5372dae1238fc1ded123c8104fdaa15862aaee69428a1820fcda';
const HASH_64_ZEROS = '4d006976636a8696d909a630a4081aad4d7c50f81afdee04020bf05086ab6a55';

describe('Blake3Test short-message verifyHash on emitted Script (F-1032)', () => {
  const rows: Array<[string, string, string, boolean]> = [
    ['32 zero bytes against the 32-byte digest', '00'.repeat(32), HASH_32_ZEROS, true],
    ['64 zero bytes against the 64-byte digest', '00'.repeat(64), HASH_64_ZEROS, true],
    ['33 zero bytes (same padded block as 32) against the 32-byte digest', '00'.repeat(33), HASH_32_ZEROS, false],
    ['32 zero bytes (same padded block as 64) against the 64-byte digest', '00'.repeat(32), HASH_64_ZEROS, false],
    ['64 zero bytes against the 32-byte digest', '00'.repeat(64), HASH_32_ZEROS, false],
  ];
  it.each(rows)('%s', (_name, message, expected, accept) => {
    const contract = ScriptExecutionContract.fromSource(source, { expected }, FILE_NAME);
    expect(contract.execute('verifyHash', [message]).success).toBe(accept);
  });

  it('the host/test model accepts the same 32-byte digest the emitted script accepts', () => {
    const contract = TestContract.fromSource(source, { expected: HASH_32_ZEROS }, FILE_NAME);
    expect(contract.call('verifyHash', { message: '00'.repeat(32) }).success).toBe(true);
    const wrong = TestContract.fromSource(source, { expected: HASH_32_ZEROS }, FILE_NAME);
    expect(wrong.call('verifyHash', { message: '00'.repeat(33) }).success).toBe(false);
  });
});
