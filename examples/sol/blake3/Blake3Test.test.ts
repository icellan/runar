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

// F-1033: malformed input sizes, on the EMITTED script. The suites above only ever
// supply well-formed operands (32-byte chaining value, 64-byte block, <= 64-byte
// message) and vary the expected digest, so a missing operand-size guard would never
// show. Each malformed row is paired with a control that uses a MATCHING digest, so a
// rejection cannot be blamed on a wrong fixture:
//   verifyCompress controls: 32-byte cv + 64-byte block against the zero-input digest
//   verifyHash control:      the 64-byte zero message against its standard digest
// and the malformed rows reuse the SAME expected digest (compress) or the standard
// digest of the actual malformed message (65 bytes, from an independent implementation:
// lukechampine.com/blake3 v1.4.1), so only the operand size differs from a valid spend.
// Proves the emitted script refuses these lengths (cv 31/33, block 63/65, message 65);
// does not prove every other length, nor the native-tier behaviour.
const COMPRESS_EXPECTED = '3c523e448860d92eefcfadcebd1873a4c2b22bd0acb7276b78e5ff58fcbd43f2'; // compress(0^32, 0^64)
const HASH_64_ZEROS_DIGEST = '4d006976636a8696d909a630a4081aad4d7c50f81afdee04020bf05086ab6a55';
const HASH_65_ZEROS_DIGEST = 'a6f791da7707e3a05a7742248eefe43f9ad4626fc21b63675367c3d1d69ec91c';

describe('Blake3Test malformed operand sizes on emitted Script (F-1033)', () => {
  const compressRows: Array<[string, number, number, boolean]> = [
    ['control: 32-byte chaining value, 64-byte block', 32, 64, true],
    ['31-byte chaining value', 31, 64, false],
    ['33-byte chaining value', 33, 64, false],
    ['63-byte block', 32, 63, false],
    ['65-byte block', 32, 65, false],
  ];
  it.each(compressRows)('verifyCompress %s', (_name, cvLen, blockLen, accept) => {
    const contract = ScriptExecutionContract.fromSource(source, { expected: COMPRESS_EXPECTED }, FILE_NAME);
    const r = contract.execute('verifyCompress', ['00'.repeat(cvLen), '00'.repeat(blockLen)]);
    expect(r.success).toBe(accept);
  });

  const hashRows: Array<[string, number, string, boolean]> = [
    ['control: 64-byte message', 64, HASH_64_ZEROS_DIGEST, true],
    ['65-byte message against its own standard digest', 65, HASH_65_ZEROS_DIGEST, false],
    ['65-byte message against the 64-byte digest', 65, HASH_64_ZEROS_DIGEST, false],
  ];
  it.each(hashRows)('verifyHash %s', (_name, msgLen, expected, accept) => {
    const contract = ScriptExecutionContract.fromSource(source, { expected }, FILE_NAME);
    expect(contract.execute('verifyHash', ['00'.repeat(msgLen)]).success).toBe(accept);
  });
});
